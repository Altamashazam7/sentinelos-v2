"""Phase 5 tests: hardened Docker and burst-only Daytona sandbox runners."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import os
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from app.models import SandboxProvider
from app.pipeline.orchestrator import SandboxRunRequest, SandboxUnavailableError
from app.services.sandbox import (
    DAYTONA_DEFAULT_IMAGE,
    PYTHON_REQUIREMENTS_FILES,
    DaytonaSandbox,
    HardenedDockerSandbox,
    PythonDependencyPlan,
    SandboxConcurrencyError,
    SandboxInputError,
    active_sandbox_counts,
    build_existing_command,
    build_regression_command,
    create_sandbox_runner,
    detect_python_dependency_plan,
    reset_sandbox_concurrency_state,
    resolve_sandbox_timeout_seconds,
)
from app.services.sandbox_apply_patch import PatchApplyError, apply_unified_diff
from app.settings import Settings

BUGGY_CALC = "def add(a, b):\n    return a - b\n"
FIXED_CALC = "def add(a, b):\n    return a + b\n"
UNIFIED_DIFF = (
    "diff --git a/app/calc.py b/app/calc.py\n"
    "--- a/app/calc.py\n"
    "+++ b/app/calc.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def add(a, b):\n"
    "-    return a - b\n"
    "+    return a + b\n"
)
REGRESSION_TEST = (
    "from app.calc import add\n\n\ndef test_add_returns_sum():\n    assert add(2, 3) == 5\n"
)
REGRESSION_PATH = "tests/test_regression.py"
FAKE_SECRET = "ghp_" + "A" * 36


@pytest.fixture(autouse=True)
def _reset_concurrency() -> Any:
    reset_sandbox_concurrency_state()
    yield
    reset_sandbox_concurrency_state()


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    (root / "app").mkdir(parents=True)
    (root / "tests").mkdir(parents=True)
    (root / "app" / "__init__.py").write_text("", encoding="utf-8")
    (root / "app" / "calc.py").write_text(BUGGY_CALC, encoding="utf-8")
    (root / "tests" / "test_existing.py").write_text(
        "def test_existing_checkout_behavior():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    # Checkout git metadata must never be uploaded to cloud sandboxes.
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    return root


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_request(checkout: Path, **overrides: Any) -> SandboxRunRequest:
    values: dict[str, Any] = {
        "incident_id": uuid.UUID("11111111-1111-4111-8111-111111111111"),
        "attempt_number": 1,
        "checkout": checkout,
        "unified_diff": UNIFIED_DIFF,
        "regression_test_path": REGRESSION_PATH,
        "regression_test_code": REGRESSION_TEST,
        "diff_sha256": _sha256(UNIFIED_DIFF),
        "test_sha256": _sha256(REGRESSION_TEST),
        "language": "python",
        "test_command": "pytest -q",
        "org_id": uuid.UUID("22222222-2222-4222-8222-222222222222"),
        "max_concurrent_sandboxes": 2,
    }
    values.update(overrides)
    return SandboxRunRequest(**values)


# ===========================================================================
# Fake Docker executor (no Docker daemon required)
# ===========================================================================
class FakeDockerExecutor:
    def __init__(self, handler: Any | None = None) -> None:
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self.pytest_calls = 0
        self._handler = handler

    def _default_response(self, args: list[str]) -> CommandResultLike:
        if args[:2] == ["docker", "run"]:
            return _command_result(0, "fake-container-id")
        if args[:2] == ["docker", "rm"]:
            return _command_result(0)
        if args[:2] == ["docker", "exec"]:
            joined = " ".join(args)
            if "workspace-src" in joined:
                return _command_result(0)
            if "apply_patch.py" in joined:
                return _command_result(0, "applied patch")
            if "pytest" in joined:
                self.pytest_calls += 1
                if self.pytest_calls == 1:
                    return _command_result(
                        1, "FAILED tests/test_regression.py - AssertionError", "AssertionError"
                    )
                if self.pytest_calls == 2:
                    return _command_result(0, "1 passed")
                return _command_result(0, "1 passed (existing)")
        return _command_result(0)

    async def __call__(
        self,
        args: Any,
        *,
        timeout: float,  # noqa: ASYNC109
    ) -> Any:
        args_list = list(args)
        self.calls.append(args_list)
        self.timeouts.append(timeout)
        if self._handler is not None:
            outcome = self._handler(args_list, len(self.calls) - 1)
            if inspect.isawaitable(outcome):
                outcome = await outcome
            if outcome is not None:
                return outcome
        return self._default_response(args_list)

    def exec_calls(self) -> list[list[str]]:
        return [call for call in self.calls if call[:2] == ["docker", "exec"]]

    def cleanup_calls(self) -> list[list[str]]:
        return [call for call in self.calls if call[:2] == ["docker", "rm"]]


def _command_result(returncode: int, stdout: str = "", stderr: str = "") -> Any:
    from app.services.sandbox import CommandResult

    return CommandResult(returncode=returncode, stdout=stdout, stderr=stderr)


CommandResultLike = Any


def _pytest_exec_calls(executor: FakeDockerExecutor) -> list[list[str]]:
    return [call for call in executor.exec_calls() if "pytest" in " ".join(call)]


def _docker_runner(
    executor: FakeDockerExecutor,
    *,
    timeout_seconds: float = 5.0,
    max_concurrent_sandboxes: int | None = None,
    install_deps: bool = True,
    install_timeout_seconds: float = 120.0,
) -> HardenedDockerSandbox:
    settings = Settings(
        _env_file=None,
        sandbox_provider="docker",
        sentinelos_docker_image="sentinel-os-sandbox:latest",
        sandbox_install_deps=install_deps,
        sandbox_install_timeout_seconds=install_timeout_seconds,
    )
    return HardenedDockerSandbox(
        settings=settings,
        timeout_seconds=timeout_seconds,
        executor=executor,
        max_concurrent_sandboxes=max_concurrent_sandboxes,
    )


# ===========================================================================
# HardenedDockerSandbox tests
# ===========================================================================
def test_docker_run_args_enforce_all_hardening_flags(checkout: Path, tmp_path: Path) -> None:
    runner = _docker_runner(FakeDockerExecutor())
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    request = _make_request(checkout)

    args = runner.build_run_args(request, "sentinelos-test-container", input_dir)

    assert args[:3] == ["docker", "run", "-d"]
    assert "--rm" in args
    assert "--name" in args and "sentinelos-test-container" in args
    assert "--network=none" in args
    assert "--read-only" in args
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges" in args
    assert "--cpus=1" in args
    assert "--memory=512m" in args
    assert "--pids-limit=64" in args
    assert "--user=10001:10001" in args
    tmpfs_values = [args[index + 1] for index, value in enumerate(args) if value == "--tmpfs"]
    assert any(
        value.startswith("/tmp:") and "size=" in value and "mode=1777" in value
        for value in tmpfs_values
    )
    assert any(
        value.startswith("/workspace:") and "size=" in value and "mode=1777" in value
        for value in tmpfs_values
    )
    assert "PYTHONPATH=/workspace" in args
    volume_values = [args[index + 1] for index, value in enumerate(args) if value == "-v"]
    assert f"{checkout.resolve()}:/workspace-src:ro" in volume_values
    assert any(value.endswith(":/sentinelos-input:ro") for value in volume_values)
    assert "sentinel-os-sandbox:latest" in args
    assert "sleep" in args
    assert str(DAYTONA_DEFAULT_IMAGE) not in " ".join(args)


async def test_docker_red_green_existing_success_never_mutates_host_checkout(
    checkout: Path,
) -> None:
    before = (checkout / "app" / "calc.py").read_text(encoding="utf-8")
    executor = FakeDockerExecutor()
    runner = _docker_runner(executor)
    request = _make_request(checkout)

    result = await runner.run_red_green(request)

    assert result.validated is True
    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is True
    assert result.provider == SandboxProvider.DOCKER
    assert result.duration_sec >= 0.0
    assert "=== red stdout ===" in result.stdout
    assert "=== green stdout ===" in result.stdout
    assert "=== existing stdout ===" in result.stdout
    assert "AssertionError" in result.stdout
    assert len(_pytest_exec_calls(executor)) == 3

    # Host checkout is untouched; the regression test file was only written inside /workspace.
    assert (checkout / "app" / "calc.py").read_text(encoding="utf-8") == before
    assert not (checkout / REGRESSION_PATH).exists()

    # Container teardown is unconditional and the ephemeral input dir is wiped.
    assert executor.cleanup_calls()
    assert executor.calls[-1][:2] == ["docker", "rm"]
    run_args = executor.calls[0]
    input_mount = next(arg for arg in run_args if arg.endswith(":/sentinelos-input:ro"))
    input_dir = input_mount.removesuffix(":/sentinelos-input:ro")
    assert not await asyncio.to_thread(os.path.exists, input_dir)
    assert active_sandbox_counts() == {}


async def test_docker_ineffective_regression_test_that_already_passes_is_rejected(
    checkout: Path,
) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            return _command_result(0, "1 passed")
        return None

    executor = FakeDockerExecutor(handler)
    runner = _docker_runner(executor)
    result = await runner.run_red_green(_make_request(checkout))

    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert "ineffective regression test" in result.stderr
    assert len(_pytest_exec_calls(executor)) == 1
    assert executor.cleanup_calls()


async def test_docker_green_failure_skips_existing_tests(checkout: Path) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            if executor.pytest_calls == 1:
                return _command_result(1, "FAILED red", "AssertionError")
            return _command_result(1, "FAILED still failing", "AssertionError")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is True
    assert result.green_after_pass is False
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert len(_pytest_exec_calls(executor)) == 2
    assert executor.cleanup_calls()


async def test_docker_green_failure_preserves_assertion_tail_over_pytest_warning(
    checkout: Path,
) -> None:
    pytest_warning = (
        "/usr/local/lib/python3.12/site-packages/pytest_asyncio/plugin.py:306: "
        "PytestDeprecationWarning: The configuration option "
        '"asyncio_default_fixture_loop_scope" is unset.\n'
        "See page https://pytest-asyncio.readthedocs.io/en/latest/reference/"
        "configuration.html#asyncio_default_fixture_loop_scope for information.\n"
    )

    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            if executor.pytest_calls == 1:
                return _command_result(1, "FAILED red\nE AssertionError: red", "")
            if executor.pytest_calls == 2:
                return _command_result(
                    1,
                    "=================================== FAILURES ===================================\n"
                    "E   AssertionError: expected Decimal('2') got 2.0\n"
                    "FAILED tests/test_regression.py - AssertionError\n",
                    pytest_warning + ("noise line for truncation\n" * 300),
                )
            return _command_result(0, "1 passed")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is True
    assert result.green_after_pass is False
    assert result.validated is False
    assert "PytestDeprecationWarning" not in result.stderr
    assert "See page https://pytest-asyncio" not in result.stderr
    assert "FAILURES" in result.stderr
    assert "AssertionError: expected Decimal('2') got 2.0" in result.stderr
    assert executor.cleanup_calls()


async def test_docker_existing_test_regression_marks_invalid(checkout: Path) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            if executor.pytest_calls == 1:
                return _command_result(1, "FAILED red", "AssertionError")
            if executor.pytest_calls == 2:
                return _command_result(0, "1 passed")
            return _command_result(1, "FAILED existing", "regression in existing suite")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is False
    assert result.validated is False
    assert executor.cleanup_calls()


async def test_docker_pytest_exit_5_existing_suite_is_treated_as_no_regression(
    checkout: Path,
) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            if executor.pytest_calls == 1:
                return _command_result(1, "FAILED red", "AssertionError")
            if executor.pytest_calls == 2:
                return _command_result(0, "1 passed")
            return _command_result(5, "no tests ran")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.existing_tests_pass is True
    assert result.validated is True


async def test_docker_red_missing_pytest_is_environment_error_not_reproduction(
    checkout: Path,
) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            return _command_result(
                1,
                "",
                "/usr/local/bin/python3: No module named pytest",
            )
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert result.environment_error is not None
    assert "No module named pytest" in result.environment_error
    assert "red-environment" in result.stderr
    assert len(_pytest_exec_calls(executor)) == 1
    assert executor.cleanup_calls()


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected_fragment"),
    [
        (127, "", "sh: 1: python3: command not found", "not found"),
        (4, "ERROR: usage: pytest [options]", "", "usage error"),
        (5, "no tests ran", "", "collected no tests"),
        (2, "ERROR collecting tests/test_regression.py", "", "collection"),
    ],
)
async def test_docker_runner_crashes_are_not_red_before_pass(
    checkout: Path,
    returncode: int,
    stdout: str,
    stderr: str,
    expected_fragment: str,
) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            return _command_result(returncode, stdout, stderr)
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is False
    assert result.validated is False
    assert result.environment_error is not None
    assert expected_fragment in result.environment_error
    assert len(_pytest_exec_calls(executor)) == 1


async def test_docker_genuine_pytest_failure_still_marks_red_before_pass(
    checkout: Path,
) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            if executor.pytest_calls == 1:
                return _command_result(
                    1,
                    "FAILED tests/test_regression.py::test_add_returns_sum - AssertionError",
                    "AssertionError",
                )
            return _command_result(0, "1 passed")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is True
    assert result.validated is True
    assert result.environment_error is None


async def test_docker_setup_failure_marks_unvalidated(checkout: Path) -> None:
    setup_error = "cp: cannot create '/workspace/app': Permission denied"

    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "workspace-src" in " ".join(args):
            return _command_result(1, "", setup_error)
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.red_before_pass is None
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert "prepare sandbox workspace" in result.stderr
    assert f"(exit 1): {setup_error}" in result.stderr
    assert len(_pytest_exec_calls(executor)) == 0
    assert executor.cleanup_calls()


def test_docker_input_dir_is_readable_by_sandbox_uid(checkout: Path) -> None:
    request = _make_request(checkout)
    input_dir = HardenedDockerSandbox._write_input_dir(request)
    try:
        for name in ("patch.diff", "regression_test", "apply_patch.py"):
            assert (input_dir / name).is_file()
        if os.name != "nt":
            # The container runs as UID 10001, not the host process UID.
            assert stat.S_IMODE(input_dir.stat().st_mode) == 0o755
            for name in ("patch.diff", "regression_test", "apply_patch.py"):
                assert stat.S_IMODE((input_dir / name).stat().st_mode) == 0o644
    finally:
        shutil.rmtree(input_dir, ignore_errors=True)


async def test_docker_timeout_returns_unvalidated_and_cleans_up(checkout: Path) -> None:
    async def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            await asyncio.sleep(5)
        return None

    executor = FakeDockerExecutor(handler)
    runner = _docker_runner(executor, timeout_seconds=0.1)
    started = time.perf_counter()
    result = await runner.run_red_green(_make_request(checkout))
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0
    assert result.validated is False
    assert "timed out" in result.stderr
    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}


async def test_docker_run_failure_fails_cleanly_as_unavailable(checkout: Path) -> None:
    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "run"]:
            return _command_result(
                1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
            )
        return None

    executor = FakeDockerExecutor(handler)
    runner = _docker_runner(executor)
    with pytest.raises(SandboxUnavailableError, match="UNAVAILABLE"):
        await runner.run_red_green(_make_request(checkout))

    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}
    # Input directory is wiped even when docker run fails.
    run_args = executor.calls[0]
    input_mount = next(arg for arg in run_args if arg.endswith(":/sentinelos-input:ro"))
    assert not await asyncio.to_thread(
        os.path.exists, input_mount.removesuffix(":/sentinelos-input:ro")
    )


async def test_docker_output_is_scrubbed_and_truncated_with_shared_64kb_helper(
    checkout: Path,
) -> None:
    huge = ("X" * 100_000) + "\n" + FAKE_SECRET + "\n" + ("Y" * 100_000)

    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            executor.pytest_calls += 1
            if executor.pytest_calls == 1:
                return _command_result(1, huge, huge)
            if executor.pytest_calls == 2:
                return _command_result(0, "1 passed", "")
            return _command_result(0, "existing passed", "")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert len(result.stdout.encode("utf-8")) <= 65_536
    assert len(result.stderr.encode("utf-8")) <= 65_536
    assert "[truncated " in result.stdout
    assert "[truncated " in result.stderr
    assert FAKE_SECRET not in result.stdout
    assert FAKE_SECRET not in result.stderr


async def test_docker_enforces_per_org_concurrency_cap(checkout: Path) -> None:
    executor_ref: dict[str, FakeDockerExecutor] = {}
    started_event = asyncio.Event()
    release_event = asyncio.Event()

    async def handler(args: list[str], index: int) -> Any:
        del index
        current = executor_ref["executor"]
        if args[:2] == ["docker", "exec"] and "pytest" in " ".join(args):
            current.pytest_calls += 1
            if current.pytest_calls == 1:
                started_event.set()
                await release_event.wait()
                return _command_result(1, "FAILED red", "AssertionError")
            if current.pytest_calls == 2:
                return _command_result(0, "1 passed")
            return _command_result(0, "existing passed")
        return None

    executor = FakeDockerExecutor(handler)
    executor_ref["executor"] = executor
    runner = _docker_runner(executor, timeout_seconds=5.0, max_concurrent_sandboxes=1)
    request = _make_request(checkout)

    first_task = asyncio.create_task(runner.run_red_green(request))
    await asyncio.wait_for(started_event.wait(), timeout=2.0)
    with pytest.raises(SandboxConcurrencyError):
        await runner.run_red_green(request)
    release_event.set()
    result = await asyncio.wait_for(first_task, timeout=5.0)
    assert result.validated is True
    assert active_sandbox_counts() == {}
    # Only one container was ever created; second request was rejected before launch.
    assert sum(1 for call in executor.calls if call[:2] == ["docker", "run"]) == 1


# ===========================================================================
# Language presets and validation
# ===========================================================================
def test_language_presets_for_python_node_and_go(checkout: Path) -> None:
    request = _make_request(checkout)

    assert build_regression_command(request, REGRESSION_PATH) == [
        "python3",
        "-m",
        "pytest",
        "-q",
        "-x",
        REGRESSION_PATH,
    ]
    assert build_existing_command(request, REGRESSION_PATH) == [
        "/bin/sh",
        "-c",
        "pytest -q",
    ]

    python_default = _make_request(checkout, test_command=None)
    assert build_existing_command(python_default, REGRESSION_PATH) == [
        "python3",
        "-m",
        "pytest",
        "-q",
        f"--ignore={REGRESSION_PATH}",
    ]

    node_request = _make_request(checkout, language="node", test_command=None)
    assert build_regression_command(node_request, "tests/calc.test.ts") == [
        "npm",
        "test",
        "--",
        "tests/calc.test.ts",
    ]
    assert build_existing_command(node_request, "tests/calc.test.ts") == ["npm", "test"]

    vitest_request = _make_request(
        checkout, language="node", test_command="npx vitest run --reporter=dot"
    )
    assert build_regression_command(vitest_request, "tests/calc.test.ts") == [
        "npx",
        "--no-install",
        "vitest",
        "run",
        "tests/calc.test.ts",
    ]
    assert build_existing_command(vitest_request, "tests/calc.test.ts") == [
        "/bin/sh",
        "-c",
        "npx vitest run --reporter=dot",
    ]

    go_test_code = 'package calc\n\nimport "testing"\n\nfunc TestAddRegression(t *testing.T) {}\n'
    go_request = _make_request(
        checkout,
        language="go",
        test_command=None,
        regression_test_path="pkg/calc_regression_test.go",
        regression_test_code=go_test_code,
    )
    assert build_regression_command(go_request, "pkg/calc_regression_test.go") == [
        "go",
        "test",
        "./pkg",
        "-run",
        "^TestAddRegression$",
        "-count=1",
    ]
    assert build_existing_command(go_request, "pkg/calc_regression_test.go") == [
        "go",
        "test",
        "./...",
    ]

    unsupported = _make_request(checkout, language="ruby")
    with pytest.raises(SandboxInputError):
        build_regression_command(unsupported, REGRESSION_PATH)
    with pytest.raises(SandboxInputError):
        build_existing_command(unsupported, REGRESSION_PATH)


async def test_docker_rejects_unsafe_regression_path(checkout: Path) -> None:
    executor = FakeDockerExecutor()
    request = _make_request(checkout, regression_test_path="../escape.py")

    with pytest.raises(SandboxInputError):
        await _docker_runner(executor).run_red_green(request)

    assert executor.calls == []
    assert active_sandbox_counts() == {}


# ===========================================================================
# Patch applier standalone script
# ===========================================================================
def test_standalone_patch_script_applies_diff_inside_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "app").mkdir(parents=True)
    (workspace / "app" / "calc.py").write_text(BUGGY_CALC, encoding="utf-8")
    patch_file = tmp_path / "patch.diff"
    patch_file.write_text(UNIFIED_DIFF, encoding="utf-8")
    script = Path(sys.modules["app.services.sandbox_apply_patch"].__file__)

    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(script), str(workspace), str(patch_file)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )

    assert proc.returncode == 0, proc.stderr
    assert (workspace / "app" / "calc.py").read_text(encoding="utf-8") == FIXED_CALC


def test_apply_patch_creates_new_file_and_rejects_traversal(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    new_file_diff = (
        "diff --git a/docs/new.txt b/docs/new.txt\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/docs/new.txt\n"
        "@@ -0,0 +1,2 @@\n"
        "+hello\n"
        "+world\n"
    )
    applied = apply_unified_diff(new_file_diff, workspace)
    assert applied == ["docs/new.txt"]
    assert (workspace / "docs" / "new.txt").read_text(encoding="utf-8") == "hello\nworld\n"

    bad_diff = (
        "diff --git a/../evil.txt b/../evil.txt\n"
        "--- /dev/null\n"
        "+++ b/../evil.txt\n"
        "@@ -0,0 +1,1 @@\n"
        "+escaped\n"
    )
    with pytest.raises(PatchApplyError):
        apply_unified_diff(bad_diff, workspace)
    assert not (tmp_path / "evil.txt").exists()


# ===========================================================================
# Fake Daytona SDK objects
# ===========================================================================
@dataclass
class FakeExecResponse:
    exit_code: int
    result: str = ""
    stderr: str = ""


class FakeDaytonaFS:
    def __init__(self) -> None:
        self.uploads: dict[str, bytes] = {}

    async def upload_file(self, data: bytes, remote_path: str) -> None:
        self.uploads[remote_path] = bytes(data)


class FakeDaytonaProcess:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str | None, int | None]] = []

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: int | None = None,  # noqa: ASYNC109
    ) -> FakeExecResponse:
        del env
        self.calls.append((command, cwd, timeout))
        response = self.handler(command, self)
        if inspect.isawaitable(response):
            response = await response
        return response


class FakeDaytonaSandbox:
    def __init__(self, handler: Any) -> None:
        self.id = f"fake-sbx-{uuid.uuid4().hex[:8]}"
        self.fs = FakeDaytonaFS()
        self.process = FakeDaytonaProcess(handler)


class DefaultDaytonaHandler:
    def __init__(self) -> None:
        self.pytest_calls = 0
        self.apply_calls = 0

    async def __call__(self, command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "apply_patch.py" in command:
            self.apply_calls += 1
            return FakeExecResponse(0, "applied patch")
        if "pytest" in command:
            self.pytest_calls += 1
            if self.pytest_calls == 1:
                return FakeExecResponse(1, "FAILED AssertionError")
            if self.pytest_calls == 2:
                return FakeExecResponse(0, "1 passed")
            return FakeExecResponse(0, "existing passed")
        return FakeExecResponse(0)


class FakeDaytonaClient:
    def __init__(
        self,
        handler: Any | None = None,
        *,
        create_error: Exception | None = None,
        stop_error: Exception | None = None,
    ) -> None:
        self.handler = handler or DefaultDaytonaHandler()
        self.create_error = create_error
        self.stop_error = stop_error
        self.created_params: list[Any] = []
        self.sandboxes: list[FakeDaytonaSandbox] = []
        self.stopped: list[FakeDaytonaSandbox] = []
        self.deleted: list[FakeDaytonaSandbox] = []
        self.events: list[str] = []
        self.closed = False

    async def create(self, params: Any) -> FakeDaytonaSandbox:
        self.created_params.append(params)
        if self.create_error is not None:
            raise self.create_error
        sandbox = FakeDaytonaSandbox(self.handler)
        self.sandboxes.append(sandbox)
        self.events.append("create")
        return sandbox

    async def stop(self, sandbox: FakeDaytonaSandbox) -> None:
        self.events.append("stop")
        self.stopped.append(sandbox)
        if self.stop_error is not None:
            raise self.stop_error

    async def delete(self, sandbox: FakeDaytonaSandbox) -> None:
        self.events.append("delete")
        self.deleted.append(sandbox)

    async def close(self) -> None:
        self.events.append("close")
        self.closed = True


# ===========================================================================
# DaytonaSandbox tests
# ===========================================================================
async def test_daytona_burst_only_creates_in_run_and_always_stops_and_deletes(
    checkout: Path,
) -> None:
    client = FakeDaytonaClient()
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)
    request = _make_request(checkout)

    # Construction / patch generation time: no sandbox exists yet (burst-only).
    assert client.created_params == []
    assert client.events == []

    result = await runner.run_red_green(request)

    assert result.validated is True
    assert result.provider == SandboxProvider.DAYTONA
    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is True
    assert len(client.created_params) == 1
    params = client.created_params[0]
    assert params.image == DAYTONA_DEFAULT_IMAGE
    assert params.auto_stop_interval == 1
    assert params.ephemeral is True
    assert params.network_block_all is True
    assert getattr(params, "labels", {}).get("incident_id") == str(request.incident_id)

    sandbox = client.sandboxes[0]
    assert client.stopped == [sandbox]
    assert client.deleted == [sandbox]
    assert client.events == ["create", "stop", "delete"]
    assert client.closed is False

    uploaded_paths = set(sandbox.fs.uploads)
    assert any(path.endswith("/workspace/app/calc.py") for path in uploaded_paths)
    assert any(path.endswith(f"/workspace/{REGRESSION_PATH}") for path in uploaded_paths)
    assert any(path.endswith("/input/patch.diff") for path in uploaded_paths)
    assert any(path.endswith("/input/apply_patch.py") for path in uploaded_paths)
    assert not any(".git" in path for path in uploaded_paths)
    assert sandbox.fs.uploads[
        next(p for p in uploaded_paths if p.endswith(f"/workspace/{REGRESSION_PATH}"))
    ] == REGRESSION_TEST.encode("utf-8")
    assert active_sandbox_counts() == {}


async def test_daytona_missing_api_key_is_unavailable_and_never_creates(
    checkout: Path,
) -> None:
    settings = Settings(sandbox_provider="daytona", daytona_api_key="")
    runner = DaytonaSandbox(settings=settings)

    with pytest.raises(SandboxUnavailableError, match="UNAVAILABLE"):
        await runner.run_red_green(_make_request(checkout))

    with pytest.raises(SandboxUnavailableError, match="UNAVAILABLE"):
        create_sandbox_runner(settings)
    assert active_sandbox_counts() == {}


def test_factory_selects_configured_provider() -> None:
    docker_runner = create_sandbox_runner(
        Settings(
            sandbox_provider="docker",
            sentinelos_docker_image="sentinel-os-sandbox:latest",
        )
    )
    assert isinstance(docker_runner, HardenedDockerSandbox)

    daytona_runner = create_sandbox_runner(
        Settings(sandbox_provider="daytona", daytona_api_key="test-key")
    )
    assert isinstance(daytona_runner, DaytonaSandbox)


async def test_daytona_unconditional_delete_even_when_exec_raises(checkout: Path) -> None:
    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "pytest" in command:
            raise RuntimeError("exec transport exploded")
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)

    with pytest.raises(RuntimeError, match="exec transport exploded"):
        await runner.run_red_green(_make_request(checkout))

    sandbox = client.sandboxes[0]
    assert client.stopped == [sandbox]
    assert client.deleted == [sandbox]
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


async def test_daytona_delete_still_runs_when_stop_fails(checkout: Path) -> None:
    client = FakeDaytonaClient(stop_error=RuntimeError("stop failed"))
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)

    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True
    assert len(client.stopped) == 1
    assert len(client.deleted) == 1
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


async def test_daytona_enforces_org_concurrency_cap_before_create(checkout: Path) -> None:
    started_event = asyncio.Event()
    release_event = asyncio.Event()
    state = {"blocked": False}

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "pytest" in command and not state["blocked"]:
            state["blocked"] = True
            started_event.set()
            await release_event.wait()
            return FakeExecResponse(1, "FAILED AssertionError")
        if "pytest" in command:
            return FakeExecResponse(
                0,
                "1 passed" if "regression" in command else "existing passed",
            )
        if "apply_patch.py" in command:
            return FakeExecResponse(0, "applied patch")
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0, max_concurrent_sandboxes=1)
    request = _make_request(checkout)

    first_task = asyncio.create_task(runner.run_red_green(request))
    await asyncio.wait_for(started_event.wait(), timeout=2.0)
    with pytest.raises(SandboxConcurrencyError):
        await runner.run_red_green(request)
    assert len(client.created_params) == 1

    release_event.set()
    result = await asyncio.wait_for(first_task, timeout=5.0)
    assert result.validated is True
    assert len(client.created_params) == 1
    assert active_sandbox_counts() == {}


async def test_daytona_timeout_marks_unvalidated_and_cleans_up(checkout: Path) -> None:
    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "pytest" in command:
            await asyncio.sleep(5)
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=0.1)
    started = time.perf_counter()
    result = await runner.run_red_green(_make_request(checkout))
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0
    assert result.validated is False
    assert "timed out" in result.stderr
    assert len(client.stopped) == 1
    assert len(client.deleted) == 1
    assert active_sandbox_counts() == {}


async def test_daytona_output_is_scrubbed_and_truncated(checkout: Path) -> None:
    huge = ("Z" * 120_000) + "\n" + FAKE_SECRET + "\n" + ("W" * 120_000)

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "pytest" in command:
            state["calls"] += 1
            if state["calls"] == 1:
                return FakeExecResponse(1, huge)
            if state["calls"] == 2:
                return FakeExecResponse(0, "1 passed")
            return FakeExecResponse(0, "existing passed")
        return FakeExecResponse(0)

    state = {"calls": 0}
    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)
    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True
    assert len(result.stdout.encode("utf-8")) <= 65_536
    assert len(result.stderr.encode("utf-8")) <= 65_536
    assert "[truncated " in result.stdout or "[truncated " in result.stderr
    assert FAKE_SECRET not in result.stdout
    assert FAKE_SECRET not in result.stderr


async def test_daytona_red_missing_pytest_is_environment_error_not_reproduction(
    checkout: Path,
) -> None:
    calls: list[str] = []

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        calls.append(command)
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "apply_patch.py" in command:
            return FakeExecResponse(0, "applied patch")
        if "pytest" in command:
            return FakeExecResponse(
                1,
                "",
                "/usr/local/bin/python3: No module named pytest",
            )
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)
    result = await runner.run_red_green(_make_request(checkout))

    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert result.environment_error is not None
    assert "No module named pytest" in result.environment_error
    assert "red-environment" in result.stderr
    assert not any("apply_patch.py" in command for command in calls)
    assert client.events == ["create", "stop", "delete"]


async def test_daytona_pytest_probe_failure_blocks_before_red(
    checkout: Path,
) -> None:
    calls: list[str] = []

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        calls.append(command)
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pytest --version" in command:
            return FakeExecResponse(
                1,
                "",
                "/usr/local/bin/python3: No module named pytest",
            )
        raise AssertionError(f"red test should not run after failed probe: {command}")

    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)
    result = await runner.run_red_green(_make_request(checkout))

    assert result.red_before_pass is False
    assert result.validated is False
    assert result.environment_error is not None
    assert "DAYTONA_SNAPSHOT" in result.environment_error
    assert "No module named pytest" in result.environment_error
    assert "red-environment" in result.stderr
    assert not any("test_regression.py" in command for command in calls)
    assert client.events == ["create", "stop", "delete"]


async def test_daytona_genuine_pytest_failure_still_marks_red_before_pass(
    checkout: Path,
) -> None:
    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pytest --version" in command:
            return FakeExecResponse(0, "pytest 8.0.0")
        if "apply_patch.py" in command:
            return FakeExecResponse(0, "applied patch")
        if "pytest" in command:
            if REGRESSION_PATH in command and "apply_patch.py" not in command:
                # First genuine red run; subsequent calls are green/existing.
                calls["pytest"] += 1
                if calls["pytest"] == 1:
                    return FakeExecResponse(
                        1,
                        "FAILED tests/test_regression.py::test_add_returns_sum - AssertionError",
                        "AssertionError",
                    )
            calls["after"] += 1
            if calls["after"] == 1:
                return FakeExecResponse(0, "1 passed")
            return FakeExecResponse(0, "existing passed")
        return FakeExecResponse(0)

    calls = {"pytest": 0, "after": 0}
    client = FakeDaytonaClient(handler)
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)
    result = await runner.run_red_green(_make_request(checkout))

    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is True
    assert result.validated is True
    assert result.environment_error is None


async def test_daytona_snapshot_setting_is_used_for_create_params(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DAYTONA_SNAPSHOT", "sentinelos-pytest-snapshot")
    settings = Settings(
        _env_file=None,
        sandbox_provider="daytona",
        daytona_api_key="test-key",
    )
    assert settings.daytona_snapshot == "sentinelos-pytest-snapshot"
    client = FakeDaytonaClient()
    runner = create_sandbox_runner(
        settings=settings,
        client_factory=lambda api_key: client,
    )
    assert isinstance(runner, DaytonaSandbox)
    assert runner.snapshot == "sentinelos-pytest-snapshot"

    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True
    params = client.created_params[0]
    assert params.snapshot == "sentinelos-pytest-snapshot"
    assert not hasattr(params, "image")
    assert params.network_block_all is True


async def test_daytona_create_failure_is_unavailable(checkout: Path) -> None:
    client = FakeDaytonaClient(create_error=RuntimeError("invalid api key"))
    runner = DaytonaSandbox(client=client, timeout_seconds=5.0)

    with pytest.raises(SandboxUnavailableError, match="UNAVAILABLE"):
        await runner.run_red_green(_make_request(checkout))

    assert client.stopped == []
    assert client.deleted == []
    assert active_sandbox_counts() == {}


async def test_daytona_factory_owned_client_is_closed(checkout: Path) -> None:
    client = FakeDaytonaClient()
    runner = create_sandbox_runner(
        Settings(sandbox_provider="daytona", daytona_api_key="test-key"),
        client_factory=lambda api_key: client,
    )
    assert isinstance(runner, DaytonaSandbox)

    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True
    assert client.closed is True
    assert client.events == ["create", "stop", "delete", "close"]


# ===========================================================================
# Configurable sandbox timeout (SANDBOX_TIMEOUT_SECONDS)
# ===========================================================================
def test_sandbox_timeout_setting_defaults_and_reads_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SANDBOX_TIMEOUT_SECONDS", raising=False)
    assert Settings(_env_file=None).sandbox_timeout_seconds == 180.0

    monkeypatch.setenv("SANDBOX_TIMEOUT_SECONDS", "240")
    settings = Settings(_env_file=None)
    assert settings.sandbox_timeout_seconds == 240.0
    assert resolve_sandbox_timeout_seconds(settings) == 240.0
    assert resolve_sandbox_timeout_seconds(settings, 45.0) == 45.0
    assert resolve_sandbox_timeout_seconds(None) == 180.0


async def test_daytona_sandbox_timeout_env_flows_to_runner_and_exec(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SANDBOX_TIMEOUT_SECONDS", "180")
    settings = Settings(
        _env_file=None,
        sandbox_provider="daytona",
        daytona_api_key="test-key",
    )
    client = FakeDaytonaClient()
    runner = create_sandbox_runner(
        settings=settings,
        client_factory=lambda api_key: client,
    )

    assert isinstance(runner, DaytonaSandbox)
    assert runner.timeout_seconds == 180.0

    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True
    sandbox = client.sandboxes[0]
    recorded_timeouts = [timeout for _cmd, _cwd, timeout in sandbox.process.calls]
    assert recorded_timeouts
    assert set(recorded_timeouts) == {180}
    assert client.created_params[0].auto_stop_interval == 3


async def test_explicit_request_timeout_overrides_daytona_configured_timeout(
    checkout: Path,
) -> None:
    settings = Settings(
        _env_file=None,
        sandbox_provider="daytona",
        daytona_api_key="test-key",
        sandbox_timeout_seconds=180.0,
    )
    client = FakeDaytonaClient()
    runner = DaytonaSandbox(settings=settings, client=client)

    assert runner.timeout_seconds == 180.0

    result = await runner.run_red_green(_make_request(checkout, timeout_seconds=240.0))

    assert result.validated is True
    sandbox = client.sandboxes[0]
    recorded_timeouts = [timeout for _cmd, _cwd, timeout in sandbox.process.calls]
    assert recorded_timeouts
    assert set(recorded_timeouts) == {240}
    assert client.created_params[0].auto_stop_interval == 4


async def test_docker_sandbox_timeout_uses_settings_and_request_override(
    checkout: Path,
) -> None:
    settings = Settings(
        _env_file=None,
        sandbox_provider="docker",
        sentinelos_docker_image="sentinel-os-sandbox:latest",
        sandbox_timeout_seconds=180.0,
    )
    executor = FakeDockerExecutor()
    runner = HardenedDockerSandbox(settings=settings, executor=executor)

    assert runner.timeout_seconds == 180.0

    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True
    run_args = executor.calls[0]
    assert run_args[run_args.index("sleep") + 1] == "185"
    run_timeout = executor.timeouts[0]
    assert 170.0 < run_timeout <= 180.0

    override_executor = FakeDockerExecutor()
    override_runner = HardenedDockerSandbox(settings=settings, executor=override_executor)
    override_result = await override_runner.run_red_green(
        _make_request(checkout, timeout_seconds=90.0)
    )

    assert override_result.validated is True
    override_args = override_executor.calls[0]
    assert override_args[override_args.index("sleep") + 1] == "95"
    assert 80.0 < override_executor.timeouts[0] <= 90.0


# ===========================================================================
# Python dependency bootstrap (inside disposable sandbox only)
# ===========================================================================
def _docker_exec_python_argv(args: list[str]) -> list[str]:
    index = args.index("python3")
    return args[index:]


def test_python_dependency_plan_detects_manifests_in_fixed_order(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    for name in (
        "setup.py",
        "pyproject.toml",
        "test-requirements.txt",
        "requirements.txt",
        "requirements-dev.txt",
    ):
        (root / name).write_text("# present\n", encoding="utf-8")

    plan = detect_python_dependency_plan(root)

    assert plan.project_file == "pyproject.toml"
    assert plan.requirements_files == PYTHON_REQUIREMENTS_FILES
    steps = plan.install_steps()
    assert [step.label for step in steps] == [
        "editable install (pyproject.toml)",
        "requirements install (requirements.txt)",
        "requirements install (requirements-dev.txt)",
        "requirements install (test-requirements.txt)",
    ]
    assert [command.argv for command in steps[0].commands] == [
        (
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "-e",
            ".",
        ),
        (
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "--no-build-isolation",
            "-e",
            ".",
        ),
    ]
    assert steps[1].commands[0].argv[-2:] == ("-r", "requirements.txt")
    assert steps[2].commands[0].argv[-2:] == ("-r", "requirements-dev.txt")
    assert steps[3].commands[0].argv[-2:] == ("-r", "test-requirements.txt")

    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "setup.py").write_text("# legacy\n", encoding="utf-8")
    legacy_plan = detect_python_dependency_plan(legacy)
    assert legacy_plan.project_file == "setup.py"
    assert legacy_plan.requirements_files == ()
    legacy_steps = legacy_plan.install_steps()
    assert len(legacy_steps) == 1
    assert legacy_steps[0].commands[0].argv[-2:] == ("-e", ".")
    assert "--no-build-isolation" in legacy_steps[0].commands[1].argv

    requirements_only = tmp_path / "requirements_only"
    requirements_only.mkdir()
    (requirements_only / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    requirements_plan = detect_python_dependency_plan(requirements_only)
    assert requirements_plan.project_file is None
    assert requirements_plan.requirements_files == ("requirements.txt",)
    assert requirements_plan.install_steps()[0].commands[0].argv[-2:] == (
        "-r",
        "requirements.txt",
    )


def test_python_dependency_plan_ignores_non_allowlisted_names_and_rejects_unsafe_values(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    for name in (
        "requirements.txt; touch pwned.txt",
        "pyproject.toml; touch pwned.txt",
        "setup.py; touch pwned.txt",
        "requirements-prod.txt",
    ):
        (root / name).write_text("# ignored\n", encoding="utf-8")

    plan = detect_python_dependency_plan(root)

    assert plan.has_dependencies is False
    assert plan.install_steps() == ()
    assert not (root / "pwned.txt").exists()

    with pytest.raises(SandboxInputError, match="unknown Python project metadata"):
        PythonDependencyPlan(
            project_file="pyproject.toml; touch pwned.txt",
            requirements_files=(),
        ).install_steps()
    with pytest.raises(SandboxInputError, match="unknown Python requirements"):
        PythonDependencyPlan(
            project_file=None,
            requirements_files=("../requirements.txt",),
        ).install_steps()
    assert not (root / "pwned.txt").exists()


def test_sandbox_dependency_install_settings_defaults_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SANDBOX_INSTALL_DEPS", raising=False)
    monkeypatch.delenv("SANDBOX_INSTALL_TIMEOUT_SECONDS", raising=False)
    defaults = Settings(_env_file=None)
    assert defaults.sandbox_install_deps is True
    assert defaults.sandbox_install_timeout_seconds == 120.0

    monkeypatch.setenv("SANDBOX_INSTALL_DEPS", "false")
    monkeypatch.setenv("SANDBOX_INSTALL_TIMEOUT_SECONDS", "45.5")
    configured = Settings(_env_file=None)
    assert configured.sandbox_install_deps is False
    assert configured.sandbox_install_timeout_seconds == 45.5

    with pytest.raises(ValueError):
        Settings(_env_file=None, sandbox_install_timeout_seconds=0)


async def test_docker_installs_python_dependencies_once_before_red(checkout: Path) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    (checkout / "setup.py").write_text("from setuptools import setup\n", encoding="utf-8")
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    (checkout / "test-requirements.txt").write_text("pytest\n", encoding="utf-8")

    events: list[str] = []
    pip_commands: list[list[str]] = []
    pytest_runs = 0

    def handler(args: list[str], index: int) -> Any:
        nonlocal pytest_runs
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            events.append("setup")
            return _command_result(0)
        if "pip" in joined:
            pip_commands.append(_docker_exec_python_argv(args))
            events.append("pip")
            return _command_result(0)
        if "pytest --version" in joined:
            events.append("probe")
            return _command_result(0, "pytest 9.2.0")
        if "apply_patch.py" in joined:
            events.append("apply")
            return _command_result(0, "applied patch")
        if "pytest" in joined:
            pytest_runs += 1
            if pytest_runs == 1:
                events.append("red")
                return _command_result(1, "FAILED AssertionError", "AssertionError")
            if pytest_runs == 2:
                events.append("green")
                return _command_result(0, "1 passed")
            events.append("existing")
            return _command_result(0, "existing passed")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert result.environment_error is None
    assert events == [
        "setup",
        "pip",
        "pip",
        "pip",
        "probe",
        "red",
        "apply",
        "green",
        "existing",
    ]
    assert pip_commands == [
        [
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "-e",
            ".",
        ],
        [
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "-r",
            "requirements.txt",
        ],
        [
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "-r",
            "test-requirements.txt",
        ],
    ]
    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}


async def test_docker_legacy_setup_py_install_falls_back_without_build_isolation(
    checkout: Path,
) -> None:
    (checkout / "setup.py").write_text("from setuptools import setup\n", encoding="utf-8")
    pip_commands: list[list[str]] = []
    pytest_runs = 0

    def handler(args: list[str], index: int) -> Any:
        nonlocal pytest_runs
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip" in joined:
            pip_commands.append(_docker_exec_python_argv(args))
            if len(pip_commands) == 1:
                return _command_result(
                    1,
                    "",
                    "Could not find setuptools build backend in build isolation",
                )
            return _command_result(0)
        if "pytest --version" in joined:
            return _command_result(0, "pytest 9.2.0")
        if "apply_patch.py" in joined:
            return _command_result(0)
        if "pytest" in joined:
            pytest_runs += 1
            if pytest_runs == 1:
                return _command_result(1, "FAILED AssertionError", "AssertionError")
            return _command_result(0, "1 passed")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert len(pip_commands) == 2
    assert "--no-build-isolation" not in pip_commands[0]
    assert pip_commands[1] == [
        "python3",
        "-m",
        "pip",
        "install",
        "--quiet",
        "--disable-pip-version-check",
        "--no-build-isolation",
        "-e",
        ".",
    ]


async def test_docker_dependency_install_disabled_skips_all_bootstrap_commands(
    checkout: Path,
) -> None:
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    executor = FakeDockerExecutor()

    result = await _docker_runner(executor, install_deps=False).run_red_green(
        _make_request(checkout)
    )

    assert result.validated is True
    exec_joined = [" ".join(call) for call in executor.exec_calls()]
    assert not any("pip" in joined for joined in exec_joined)
    assert not any("pytest --version" in joined for joined in exec_joined)


async def test_docker_dependency_install_failure_blocks_with_scrubbed_environment_error(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    pip_attempts = 0
    pytest_seen = False

    def handler(args: list[str], index: int) -> Any:
        nonlocal pip_attempts, pytest_seen
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip" in joined:
            pip_attempts += 1
            return _command_result(
                1,
                "",
                f"ERROR: dependency resolution failed token={FAKE_SECRET}",
            )
        if "pytest" in joined:
            pytest_seen = True
            return _command_result(1, "FAILED", "AssertionError")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert pip_attempts == 1
    assert pytest_seen is False
    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert result.environment_error is not None
    assert result.environment_error.startswith("dependency installation failed")
    assert "exited 1" in result.environment_error
    assert "dependency resolution failed" in result.environment_error
    assert FAKE_SECRET not in result.environment_error
    assert "[REDACTED:" in result.environment_error
    assert "Sandbox environment error: dependency installation failed" in result.stderr
    assert FAKE_SECRET not in result.stderr
    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}


async def test_docker_dependency_install_timeout_blocks_without_running_red(
    checkout: Path,
) -> None:
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    pip_attempts = 0
    pytest_seen = False

    async def handler(args: list[str], index: int) -> Any:
        nonlocal pip_attempts, pytest_seen
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip" in joined:
            pip_attempts += 1
            await asyncio.sleep(5)
            return _command_result(0)
        if "pytest" in joined:
            pytest_seen = True
            return _command_result(1, "FAILED", "AssertionError")
        return None

    executor = FakeDockerExecutor(handler)
    runner = _docker_runner(executor, timeout_seconds=5.0, install_timeout_seconds=0.1)
    started = time.perf_counter()
    result = await runner.run_red_green(_make_request(checkout))
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0
    assert pip_attempts == 1
    assert pytest_seen is False
    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert result.environment_error is not None
    assert result.environment_error.startswith("dependency installation failed")
    assert "timed out" in result.environment_error
    assert "Sandbox environment error: dependency installation failed" in result.stderr
    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}


async def test_docker_pytest_unavailable_after_install_is_dependency_environment_error(
    checkout: Path,
) -> None:
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    probe_seen = False
    regression_seen = False

    def handler(args: list[str], index: int) -> Any:
        nonlocal probe_seen, regression_seen
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip" in joined:
            return _command_result(0)
        if "pytest --version" in joined:
            probe_seen = True
            return _command_result(1, "", "No module named pytest")
        if "pytest" in joined:
            regression_seen = True
            return _command_result(1, "FAILED", "AssertionError")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert probe_seen is True
    assert regression_seen is False
    assert result.red_before_pass is False
    assert result.validated is False
    assert result.environment_error is not None
    assert result.environment_error.startswith("dependency installation failed")
    assert "pytest runner unavailable after install" in result.environment_error
    assert "No module named pytest" in result.environment_error


def _daytona_runner(
    client: FakeDaytonaClient,
    *,
    install_deps: bool = True,
    install_timeout_seconds: float = 120.0,
    timeout_seconds: float = 5.0,
) -> DaytonaSandbox:
    settings = Settings(
        _env_file=None,
        sandbox_provider="daytona",
        daytona_api_key="test-key",
        sandbox_install_deps=install_deps,
        sandbox_install_timeout_seconds=install_timeout_seconds,
    )
    return DaytonaSandbox(
        settings=settings,
        client=client,
        timeout_seconds=timeout_seconds,
    )


async def test_daytona_dependency_bootstrap_omits_domain_allow_list_and_runs_once(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    (checkout / "setup.py").write_text("from setuptools import setup\n", encoding="utf-8")
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    events: list[str] = []
    pip_commands: list[str] = []
    pytest_runs = 0

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        nonlocal pytest_runs
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pip install" in command:
            pip_commands.append(command)
            events.append("pip")
            return FakeExecResponse(0)
        if "pytest --version" in command:
            events.append("probe")
            return FakeExecResponse(0, "pytest 9.2.0")
        if "apply_patch.py" in command:
            events.append("apply")
            return FakeExecResponse(0, "applied patch")
        if "pytest" in command:
            pytest_runs += 1
            if pytest_runs == 1:
                events.append("red")
                return FakeExecResponse(1, "FAILED AssertionError")
            if pytest_runs == 2:
                events.append("green")
                return FakeExecResponse(0, "1 passed")
            events.append("existing")
            return FakeExecResponse(0, "existing passed")
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    result = await _daytona_runner(client).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert events == ["pip", "pip", "probe", "red", "apply", "green", "existing"]
    assert pip_commands == [
        "python3 -m pip install --quiet --disable-pip-version-check -e .",
        "python3 -m pip install --quiet --disable-pip-version-check -r requirements.txt",
    ]
    params = client.created_params[0]
    assert getattr(params, "domain_allow_list", None) is None
    assert getattr(params, "network_block_all", None) is None
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


async def test_daytona_dependency_bootstrap_disabled_keeps_network_blocked(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    client = FakeDaytonaClient()

    result = await _daytona_runner(client, install_deps=False).run_red_green(
        _make_request(checkout)
    )

    assert result.validated is True
    params = client.created_params[0]
    assert params.network_block_all is True
    assert getattr(params, "domain_allow_list", None) is None
    commands = [command for command, _cwd, _timeout in client.sandboxes[0].process.calls]
    assert not any("pip install" in command for command in commands)
    assert sum("pytest --version" in command for command in commands) == 1


async def test_daytona_dependency_install_failure_blocks_and_tears_down(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    regression_seen = False

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        nonlocal regression_seen
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pip install" in command:
            return FakeExecResponse(
                1,
                "",
                f"ERROR: failed to resolve dependency token={FAKE_SECRET}",
            )
        if "pytest" in command:
            regression_seen = True
            return FakeExecResponse(1, "FAILED", "AssertionError")
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    result = await _daytona_runner(client).run_red_green(_make_request(checkout))

    assert regression_seen is False
    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert result.environment_error is not None
    assert result.environment_error.startswith("dependency installation failed")
    assert "exited 1" in result.environment_error
    assert FAKE_SECRET not in result.environment_error
    assert "[REDACTED:" in result.environment_error
    assert "Sandbox environment error: dependency installation failed" in result.stderr
    assert FAKE_SECRET not in result.stderr
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


async def test_daytona_dependency_install_timeout_blocks_honestly(checkout: Path) -> None:
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    regression_seen = False

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        nonlocal regression_seen
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pip install" in command:
            await asyncio.sleep(5)
            return FakeExecResponse(0)
        if "pytest" in command:
            regression_seen = True
            return FakeExecResponse(1, "FAILED", "AssertionError")
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    runner = _daytona_runner(client, timeout_seconds=5.0, install_timeout_seconds=0.1)
    started = time.perf_counter()
    result = await runner.run_red_green(_make_request(checkout))
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0
    assert regression_seen is False
    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.validated is False
    assert result.environment_error is not None
    assert result.environment_error.startswith("dependency installation failed")
    assert "timed out" in result.environment_error
    assert "Sandbox environment error: dependency installation failed" in result.stderr
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


async def test_docker_metadata_generation_failure_falls_back_to_src_pythonpath(
    checkout: Path,
) -> None:
    (checkout / "src").mkdir()
    (checkout / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    pip_commands: list[list[str]] = []
    pytest_commands: list[list[str]] = []
    pytest_runs = 0

    def handler(args: list[str], index: int) -> Any:
        nonlocal pytest_runs
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip install" in joined:
            pip_commands.append(args)
            return _command_result(
                1,
                "",
                f"ERROR: build failed\nerror: metadata-generation-failed\ntoken={FAKE_SECRET}",
            )
        if "pytest --version" in joined:
            pytest_commands.append(args)
            return _command_result(0, "pytest 9.2.0")
        if "apply_patch.py" in joined:
            return _command_result(0, "applied patch")
        if "pytest" in joined:
            pytest_commands.append(args)
            pytest_runs += 1
            if pytest_runs == 1:
                return _command_result(1, "FAILED AssertionError", "AssertionError")
            if pytest_runs == 2:
                return _command_result(0, "1 passed")
            return _command_result(0, "existing passed")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is True
    assert result.environment_error is None
    assert len(pip_commands) == 1
    assert len(pytest_commands) == 4  # probe + red + green + existing
    assert all("PYTHONPATH=src:." in args for args in pytest_commands)
    assert "metadata-generation-failed" in result.stderr
    assert "WARNING" in result.stderr
    assert "PYTHONPATH=src:." in result.stderr
    assert FAKE_SECRET not in result.stderr
    assert "[REDACTED:" in result.stderr
    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}


async def test_docker_metadata_fallback_installs_requirements_and_uses_flat_pythonpath(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    pip_commands: list[list[str]] = []
    pytest_commands: list[list[str]] = []
    pytest_runs = 0

    def handler(args: list[str], index: int) -> Any:
        nonlocal pytest_runs
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip install" in joined:
            pip_commands.append(args)
            if "-e" in args:
                return _command_result(1, "", "error: metadata-generation-failed")
            return _command_result(0)
        if "pytest --version" in joined:
            pytest_commands.append(args)
            return _command_result(0, "pytest 9.2.0")
        if "apply_patch.py" in joined:
            return _command_result(0, "applied patch")
        if "pytest" in joined:
            pytest_commands.append(args)
            pytest_runs += 1
            if pytest_runs == 1:
                return _command_result(1, "FAILED AssertionError", "AssertionError")
            if pytest_runs == 2:
                return _command_result(0, "1 passed")
            return _command_result(0, "existing passed")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert result.environment_error is None
    assert len(pip_commands) == 2
    assert any("-r" in args and "requirements.txt" in args for args in pip_commands)
    assert len(pytest_commands) == 4
    assert all("PYTHONPATH=." in args for args in pytest_commands)
    assert all("PYTHONPATH=src:." not in args for args in pytest_commands)
    assert "metadata-generation-failed" in result.stderr


async def test_docker_metadata_fallback_still_fails_closed_when_requirements_fail(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    (checkout / "requirements.txt").write_text("werkzeug\n", encoding="utf-8")
    pytest_seen = False

    def handler(args: list[str], index: int) -> Any:
        nonlocal pytest_seen
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip install" in joined:
            if "-e" in args:
                return _command_result(1, "", "error: metadata-generation-failed")
            return _command_result(1, "", f"ERROR: requirements failed token={FAKE_SECRET}")
        if "pytest" in joined:
            pytest_seen = True
            return _command_result(1, "FAILED", "AssertionError")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert pytest_seen is False
    assert result.validated is False
    assert result.red_before_pass is False
    assert result.environment_error is not None
    assert result.environment_error.startswith("dependency installation failed")
    assert "requirements install (requirements.txt)" in result.environment_error
    assert "metadata-generation-failed" in result.stderr
    assert FAKE_SECRET not in result.environment_error
    assert FAKE_SECRET not in result.stderr
    assert executor.cleanup_calls()
    assert active_sandbox_counts() == {}


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected_fragment"),
    [
        (
            4,
            "",
            "ModuleNotFoundError: No module named 'urllib3'",
            "ModuleNotFoundError",
        ),
        (
            2,
            "ERROR collecting tests/test_regression.py",
            "",
            "collection",
        ),
    ],
)
async def test_docker_metadata_fallback_fails_closed_on_module_or_collection_error(
    checkout: Path,
    returncode: int,
    stdout: str,
    stderr: str,
    expected_fragment: str,
) -> None:
    (checkout / "src").mkdir()
    (checkout / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")

    def handler(args: list[str], index: int) -> Any:
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip install" in joined:
            return _command_result(1, "", "error: metadata-generation-failed")
        if "pytest --version" in joined:
            assert "PYTHONPATH=src:." in args
            return _command_result(0, "pytest 9.2.0")
        if "pytest" in joined:
            assert "PYTHONPATH=src:." in args
            return _command_result(returncode, stdout, stderr)
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert result.validated is False
    assert result.red_before_pass is False
    assert result.green_after_pass is None
    assert result.existing_tests_pass is None
    assert result.environment_error is not None
    assert expected_fragment in result.environment_error
    assert "Sandbox environment error" in result.stderr
    assert executor.cleanup_calls()


async def test_docker_metadata_fallback_fails_closed_when_pytest_is_missing(
    checkout: Path,
) -> None:
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    regression_seen = False

    def handler(args: list[str], index: int) -> Any:
        nonlocal regression_seen
        del index
        if args[:2] != ["docker", "exec"]:
            return None
        joined = " ".join(args)
        if "workspace-src" in joined:
            return _command_result(0)
        if "pip install" in joined:
            return _command_result(1, "", "error: metadata-generation-failed")
        if "pytest --version" in joined:
            return _command_result(1, "", "No module named pytest")
        if "pytest" in joined:
            regression_seen = True
            return _command_result(1, "FAILED", "AssertionError")
        return None

    executor = FakeDockerExecutor(handler)
    result = await _docker_runner(executor).run_red_green(_make_request(checkout))

    assert regression_seen is False
    assert result.validated is False
    assert result.red_before_pass is False
    assert result.environment_error is not None
    assert "No module named pytest" in result.environment_error
    assert executor.cleanup_calls()


async def test_daytona_metadata_generation_failure_falls_back_to_src_pythonpath(
    checkout: Path,
) -> None:
    (checkout / "src").mkdir()
    (checkout / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")
    pip_commands: list[str] = []
    pytest_commands: list[str] = []
    pytest_runs = 0

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        nonlocal pytest_runs
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pip install" in command:
            pip_commands.append(command)
            return FakeExecResponse(
                1,
                "",
                f"ERROR: build failed\nerror: metadata-generation-failed\ntoken={FAKE_SECRET}",
            )
        if "pytest --version" in command:
            pytest_commands.append(command)
            return FakeExecResponse(0, "pytest 9.2.0")
        if "apply_patch.py" in command:
            return FakeExecResponse(0, "applied patch")
        if "pytest" in command:
            pytest_commands.append(command)
            pytest_runs += 1
            if pytest_runs == 1:
                return FakeExecResponse(1, "FAILED AssertionError")
            if pytest_runs == 2:
                return FakeExecResponse(0, "1 passed")
            return FakeExecResponse(0, "existing passed")
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    result = await _daytona_runner(client).run_red_green(_make_request(checkout))

    assert result.validated is True
    assert result.red_before_pass is True
    assert result.green_after_pass is True
    assert result.existing_tests_pass is True
    assert result.environment_error is None
    assert len(pip_commands) == 1
    assert len(pytest_commands) == 4
    assert all("PYTHONPATH=src:." in command for command in pytest_commands)
    assert "metadata-generation-failed" in result.stderr
    assert "WARNING" in result.stderr
    assert FAKE_SECRET not in result.stderr
    assert "[REDACTED:" in result.stderr
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


async def test_daytona_metadata_fallback_fails_closed_on_module_not_found_exit4(
    checkout: Path,
) -> None:
    (checkout / "src").mkdir()
    (checkout / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (checkout / "pyproject.toml").write_text("[project]\nname = 'calc'\n", encoding="utf-8")

    async def handler(command: str, process: FakeDaytonaProcess) -> FakeExecResponse:
        del process
        if command.startswith("mkdir -p"):
            return FakeExecResponse(0)
        if "pip install" in command:
            return FakeExecResponse(1, "", "error: metadata-generation-failed")
        if "pytest --version" in command:
            assert "PYTHONPATH=src:." in command
            return FakeExecResponse(0, "pytest 9.2.0")
        if "pytest" in command:
            assert "PYTHONPATH=src:." in command
            return FakeExecResponse(
                4,
                "",
                "ModuleNotFoundError: No module named 'urllib3'",
            )
        return FakeExecResponse(0)

    client = FakeDaytonaClient(handler)
    result = await _daytona_runner(client).run_red_green(_make_request(checkout))

    assert result.validated is False
    assert result.red_before_pass is False
    assert result.environment_error is not None
    assert "ModuleNotFoundError" in result.environment_error
    assert "Sandbox environment error" in result.stderr
    assert client.events == ["create", "stop", "delete"]
    assert active_sandbox_counts() == {}


# ===========================================================================
# Opt-in real Docker integration test
# ===========================================================================
def _docker_daemon_status() -> tuple[bool, str]:
    try:
        proc = subprocess.run(  # noqa: S603
            ["docker", "info"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        return False, "docker CLI not found"
    except subprocess.TimeoutExpired:
        return False, "docker info timed out"
    except OSError as exc:
        return False, f"docker CLI error: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        return False, f"Docker daemon unreachable: {detail[0] if detail else 'docker info failed'}"
    return True, ""


def _docker_image_exists(image: str) -> bool:
    try:
        proc = subprocess.run(  # noqa: S603
            ["docker", "image", "inspect", image],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


@pytest.mark.skipif(
    os.environ.get("SENTINELOS_RUN_DOCKER_TESTS") != "1",
    reason=(
        "opt-in real Docker integration test: set SENTINELOS_RUN_DOCKER_TESTS=1 "
        "(requires reachable Docker daemon and built sandbox image)"
    ),
)
async def test_hardened_docker_sandbox_real_docker_integration(checkout: Path) -> None:
    available, reason = _docker_daemon_status()
    if not available:
        pytest.skip(reason)
    image = "sentinel-os-sandbox:latest"
    if not _docker_image_exists(image):
        pytest.skip(f"sandbox image {image!r} not built; run `just sandbox`")

    runner = HardenedDockerSandbox(
        settings=Settings(sandbox_provider="docker", sentinelos_docker_image=image),
        timeout_seconds=60.0,
    )
    result = await runner.run_red_green(_make_request(checkout))

    assert result.validated is True, result.stderr
    assert result.provider == SandboxProvider.DOCKER
    assert "AssertionError" in result.stdout or "AssertionError" in result.stderr
    assert (checkout / "app" / "calc.py").read_text(encoding="utf-8") == BUGGY_CALC
    assert not (checkout / REGRESSION_PATH).exists()
