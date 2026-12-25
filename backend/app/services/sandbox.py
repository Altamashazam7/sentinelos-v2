"""Burst-only sandbox runners for red -> green -> existing-test verification.

Two concrete runners implement the orchestrator's :class:`SandboxRunner`
protocol:

* :class:`HardenedDockerSandbox` runs a locked-down local Docker container:
  no network, read-only root filesystem, size-limited tmpfs, all capabilities
  dropped, ``no-new-privileges``, 1 CPU, 512 MB RAM, 64 PID limit, non-root UID
  ``10001`` and a hard wall-clock timeout resolved from
  :attr:`Settings.sandbox_timeout_seconds`. The checkout is mounted
  read-only and copied into an isolated in-container workspace so the host
  repository is never mutated.
* :class:`DaytonaSandbox` is strictly **burst-only**: it creates a cloud sandbox
  only inside :meth:`run_red_green` (never during LLM inference), enforces the
  per-org concurrency cap before creation, wraps all work in a hard wall-clock
  timeout resolved from :attr:`Settings.sandbox_timeout_seconds` and stops
  *and* deletes the sandbox unconditionally in ``finally``.
  Without ``DAYTONA_API_KEY`` it fails cleanly as ``UNAVAILABLE``.

Both runners enforce strict verification semantics:

1. Regression test alone on the unpatched checkout must **fail**
   (``red_before_pass=True``; if it already passes the test is ineffective and
   validation is rejected).
2. After applying the exact patch + regression test, the regression test must
   **pass** (``green_after_pass=True``).
3. Existing tests must still **pass** (``existing_tests_pass=True``).

No result is ever fabricated; failures return observed flags with bounded,
scrubbed stdout/stderr.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import math
import os
import re
import shlex
import shutil
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Protocol
from uuid import uuid4

from app.models import SandboxProvider
from app.pipeline.orchestrator import (
    SandboxRunner,
    SandboxRunRequest,
    SandboxRunResult,
    SandboxUnavailableError,
)
from app.security import scrub_text
from app.services.output import (
    format_failure_excerpt,
    strip_pytest_warning_noise,
    truncate_output,
)
from app.settings import Settings, get_settings

# ===========================================================================
# Public constants
# ===========================================================================
SANDBOX_TIMEOUT_SECONDS = 180.0
DAYTONA_AUTO_STOP_MINUTES = 1
DOCKER_IMAGE_DEFAULT = "sentinel-os-sandbox:latest"
DOCKER_USER = "10001:10001"
DOCKER_WORKSPACE = "/workspace"
DOCKER_SOURCE_MOUNT = "/workspace-src"
DOCKER_INPUT_MOUNT = "/sentinelos-input"
# Docker inherits an existing image directory's restrictive permissions for a
# tmpfs mount unless an explicit mode is supplied. mode=1777 guarantees the
# non-root sandbox UID (10001) can create files in /tmp and /workspace while
# keeping the in-container tmpfs non-setuid/non-device. Workspace scripts remain
# executable because /tmp and /workspace intentionally remain exec-capable.
DOCKER_TMPFS_TMP = "/tmp:rw,nosuid,nodev,size=64m,mode=1777"  # noqa: S108
DOCKER_TMPFS_WORKSPACE = "/workspace:rw,nosuid,nodev,size=256m,mode=1777"
CLEANUP_TIMEOUT_SECONDS = 10.0

DAYTONA_DEFAULT_IMAGE = "python:3.12-slim"
PYTHON_PROJECT_FILES: tuple[str, ...] = ("pyproject.toml", "setup.py")
PYTHON_REQUIREMENTS_FILES: tuple[str, ...] = (
    "requirements.txt",
    "requirements-dev.txt",
    "test-requirements.txt",
)
MAX_UPLOAD_FILES = 1000
MAX_UPLOAD_FILE_BYTES = 1_000_000
MAX_UPLOAD_TOTAL_BYTES = 16_000_000
MAX_DIRECTORY_LIST_OUTPUT = 2000

SUPPORTED_LANGUAGES: frozenset[str] = frozenset({"python", "node", "go"})

_DOCKER_RED_SETUP_SCRIPT = (
    "set -eu\n"
    # Copy without preserving ownership/timestamps (CAP_CHOWN is dropped); mode
    # bits are kept so executable test scripts still work. Copied entries are
    # owned by UID 10001, and only those entries are made owner-writable below.
    "cp -R --no-preserve=ownership,timestamps /workspace-src/. /workspace/\n"
    "find /workspace -mindepth 1 -exec chmod u+rwX {} +\n"
    "rm -rf /workspace/.git\n"
    'mkdir -p "/workspace/$(dirname "$SENTINELOS_TEST_PATH")"\n'
    'cp /sentinelos-input/regression_test "/workspace/$SENTINELOS_TEST_PATH"\n'
)
_DOCKER_GREEN_SETUP_SCRIPT = (
    "set -eu\n"
    "python3 /sentinelos-input/apply_patch.py /workspace /sentinelos-input/patch.diff\n"
    'mkdir -p "/workspace/$(dirname "$SENTINELOS_TEST_PATH")"\n'
    'cp /sentinelos-input/regression_test "/workspace/$SENTINELOS_TEST_PATH"\n'
)

_SKIP_UPLOAD_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".next",
        "dist",
        "build",
        "target",
    }
)
_SKIP_UPLOAD_FILES: frozenset[str] = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_GO_TEST_FUNC_RE = re.compile(r"^\s*func\s+(Test[A-Za-z0-9_]+)\s*\(", re.MULTILINE)


# ===========================================================================
# Typed errors and helper models
# ===========================================================================
class SandboxError(RuntimeError):
    """Base error for sandbox execution failures."""


class SandboxInputError(SandboxError, ValueError):
    """The sandbox request is invalid (unsafe path, unsupported language...)."""


class SandboxConcurrencyError(SandboxUnavailableError):
    """The org already has the maximum allowed number of active sandboxes."""


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class CommandExecutor(Protocol):
    """Async command executor abstraction (injectable for unit tests)."""

    async def __call__(
        self,
        args: Sequence[str],
        *,
        timeout: float,  # noqa: ASYNC109
    ) -> CommandResult: ...


@dataclass
class _StageOutcome:
    red_before_pass: bool | None = None
    green_after_pass: bool | None = None
    existing_tests_pass: bool | None = None
    environment_error: str | None = None


@dataclass
class _OutputBuffers:
    stdout: list[str] = field(default_factory=list)
    stderr: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class DependencyInstallCommand:
    """One allowlisted dependency-install command executed inside the sandbox."""

    label: str
    argv: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DependencyInstallStep:
    """A dependency step with optional ordered fallback commands."""

    label: str
    commands: tuple[DependencyInstallCommand, ...]


@dataclass(frozen=True, slots=True)
class PythonDependencyPlan:
    """Deterministic Python dependency bootstrap plan from fixed manifest names."""

    project_file: str | None
    requirements_files: tuple[str, ...]
    has_setup_py: bool = False

    @property
    def has_dependencies(self) -> bool:
        return self.project_file is not None or bool(self.requirements_files)

    def install_steps(self) -> tuple[DependencyInstallStep, ...]:
        if self.project_file is not None and self.project_file not in PYTHON_PROJECT_FILES:
            raise SandboxInputError(f"unknown Python project metadata file: {self.project_file!r}")
        for requirements_file in self.requirements_files:
            if requirements_file not in PYTHON_REQUIREMENTS_FILES:
                raise SandboxInputError(f"unknown Python requirements file: {requirements_file!r}")

        steps: list[DependencyInstallStep] = []
        if self.project_file is not None:
            primary = DependencyInstallCommand(
                f"editable install ({self.project_file})",
                _pip_install_command("-e", "."),
            )
            project_commands: list[DependencyInstallCommand] = [primary]
            if self.project_file == "setup.py" or self.has_setup_py:
                # Older repos often only have setup.py and no cached build
                # backend. Try a no-build-isolation retry before failing.
                project_commands.append(
                    DependencyInstallCommand(
                        f"editable install fallback ({self.project_file}, --no-build-isolation)",
                        _pip_install_command("--no-build-isolation", "-e", "."),
                    )
                )
            steps.append(
                DependencyInstallStep(
                    label=f"editable install ({self.project_file})",
                    commands=tuple(project_commands),
                )
            )
        for requirements_file in self.requirements_files:
            steps.append(
                DependencyInstallStep(
                    label=f"requirements install ({requirements_file})",
                    commands=(
                        DependencyInstallCommand(
                            f"requirements install ({requirements_file})",
                            _pip_install_command("-r", requirements_file),
                        ),
                    ),
                )
            )
        return tuple(steps)


@dataclass(frozen=True, slots=True)
class _BootstrapOutcome:
    proceed: bool
    installed: bool
    fallback_pythonpath: str | None = None


_METADATA_GENERATION_FAILED_RE = re.compile(
    r"metadata[-_ ]generation[-_ ]failed",
    re.IGNORECASE,
)


def _has_metadata_generation_failure(result: CommandResult | None) -> bool:
    if result is None:
        return False
    output = "\n".join(part for part in (result.stderr, result.stdout) if part)
    return bool(_METADATA_GENERATION_FAILED_RE.search(output))


def _metadata_fallback_pythonpath(checkout: Path) -> str:
    """PYTHONPATH used after an editable pyproject metadata failure.

    Prefer ``src:.`` for src-layout projects, otherwise ``.``. This never
    pretends the package was installed; it only lets pytest import from the
    checkout directly.
    """

    src = checkout / "src"
    try:
        if src.is_dir() and not src.is_symlink():
            return "src:."
    except OSError:
        pass
    return "."


def _pip_install_command(*requirements_args: str) -> tuple[str, ...]:
    return (
        "python3",
        "-m",
        "pip",
        "install",
        "--quiet",
        "--disable-pip-version-check",
        *requirements_args,
    )


def _is_regular_checkout_file(root: Path, filename: str) -> bool:
    path = root / filename
    try:
        if path.is_symlink():
            return False
        return path.is_file()
    except OSError:
        return False


def detect_python_dependency_plan(checkout: str | Path) -> PythonDependencyPlan:
    """Detect allowlisted Python manifests at the checkout root, deterministically.

    ``pyproject.toml`` takes precedence over ``setup.py`` for the editable project
    install; ``setup.py`` is still tracked so older repos can use a
    ``--no-build-isolation`` fallback. Requirements files are installed in fixed
    order only when present. Symlinks and all other names are ignored.
    """

    root = Path(checkout)
    has_pyproject = _is_regular_checkout_file(root, "pyproject.toml")
    has_setup_py = _is_regular_checkout_file(root, "setup.py")
    if has_pyproject:
        project_file: str | None = "pyproject.toml"
    elif has_setup_py:
        project_file = "setup.py"
    else:
        project_file = None
    requirements_files = tuple(
        filename
        for filename in PYTHON_REQUIREMENTS_FILES
        if _is_regular_checkout_file(root, filename)
    )
    return PythonDependencyPlan(
        project_file=project_file,
        requirements_files=requirements_files,
        has_setup_py=has_setup_py,
    )


def _dependency_environment_failure(
    state: _StageOutcome,
    buffers: _OutputBuffers,
    reason: str,
) -> _BootstrapOutcome:
    state.red_before_pass = False
    state.environment_error = reason
    buffers.stderr.append(f"=== dependency-install ===\nSandbox environment error: {reason}")
    return _BootstrapOutcome(proceed=False, installed=False)


async def _bootstrap_python_dependencies(
    *,
    checkout: Path,
    language: str,
    install_deps: bool,
    install_timeout_seconds: float,
    deadline: float,
    execute: CommandExecutor,
    state: _StageOutcome,
    buffers: _OutputBuffers,
) -> _BootstrapOutcome:
    """Install allowlisted Python manifests once inside the disposable sandbox."""

    if not install_deps or language != "python":
        return _BootstrapOutcome(proceed=True, installed=False)

    plan = detect_python_dependency_plan(checkout)
    steps = plan.install_steps()
    if not steps:
        return _BootstrapOutcome(proceed=True, installed=False)

    bootstrap_deadline = min(
        deadline, time.perf_counter() + max(0.001, float(install_timeout_seconds))
    )
    timeout_label = f"{float(install_timeout_seconds):g}s"
    fallback_pythonpath: str | None = None
    for step in steps:
        last_result: CommandResult | None = None
        metadata_generation_failed = False
        is_pyproject_editable_step = (
            plan.project_file == "pyproject.toml"
            and step.label == f"editable install ({plan.project_file})"
        )
        for command in step.commands:
            remaining = bootstrap_deadline - time.perf_counter()
            if remaining <= 0:
                return _dependency_environment_failure(
                    state,
                    buffers,
                    f"dependency installation failed ({step.label} timed out after "
                    f"{timeout_label})",
                )
            try:
                async with asyncio.timeout(remaining):
                    result = await execute(command.argv, timeout=remaining)
            except TimeoutError:
                return _dependency_environment_failure(
                    state,
                    buffers,
                    f"dependency installation failed ({step.label} timed out after "
                    f"{timeout_label})",
                )
            _record_stage(buffers, "dependency-install", result)
            if result.returncode == 0:
                last_result = None
                break
            if is_pyproject_editable_step and _has_metadata_generation_failure(result):
                metadata_generation_failed = True
            last_result = result
        else:
            if is_pyproject_editable_step and metadata_generation_failed:
                fallback_pythonpath = _metadata_fallback_pythonpath(Path(checkout))
                detail = (
                    _failure_detail(last_result, max_bytes=600)
                    if last_result is not None
                    else "no output"
                )
                warning = (
                    "WARNING: editable install of pyproject.toml failed with "
                    "metadata-generation-failed; continuing without editable install "
                    f"and using PYTHONPATH={fallback_pythonpath} for pytest. "
                    f"Scrubbed pip detail: {detail}"
                )
                buffers.stderr.append(f"=== dependency-install warning ===\n{scrub_text(warning)}")
                continue
            detail = (
                _failure_detail(last_result, max_bytes=400)
                if last_result is not None
                else "no output"
            )
            returncode = last_result.returncode if last_result is not None else 1
            return _dependency_environment_failure(
                state,
                buffers,
                f"dependency installation failed ({step.label} exited {returncode}): {detail}",
            )
    if fallback_pythonpath is not None:
        return _BootstrapOutcome(
            proceed=True,
            installed=False,
            fallback_pythonpath=fallback_pythonpath,
        )
    return _BootstrapOutcome(proceed=True, installed=True)


def _pytest_unavailable_after_install_error(
    probe_result: CommandResult,
) -> str:
    detail = _failure_detail(probe_result, max_bytes=400)
    return (
        "dependency installation failed (pytest runner unavailable after install, "
        f"`python3 -m pytest --version` exited {probe_result.returncode}): {detail}"
    )


# ===========================================================================
# Per-org sandbox concurrency registry
# ===========================================================================
class _ConcurrencyRegistry:
    """Thread-safe per-(provider, org) active sandbox counter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[tuple[str, str], int] = {}

    def try_acquire(self, provider: str, org_key: str, limit: int) -> bool:
        effective_limit = max(1, int(limit))
        key = (provider, org_key)
        with self._lock:
            current = self._active.get(key, 0)
            if current >= effective_limit:
                return False
            self._active[key] = current + 1
            return True

    def release(self, provider: str, org_key: str) -> None:
        key = (provider, org_key)
        with self._lock:
            current = self._active.get(key, 0)
            if current <= 1:
                self._active.pop(key, None)
            else:
                self._active[key] = current - 1

    def snapshot(self) -> dict[tuple[str, str], int]:
        with self._lock:
            return dict(self._active)

    def reset(self) -> None:
        with self._lock:
            self._active.clear()


_CONCURRENCY = _ConcurrencyRegistry()


def reset_sandbox_concurrency_state() -> None:
    """Clear active sandbox counters (used by tests for isolation)."""

    _CONCURRENCY.reset()


def active_sandbox_counts() -> dict[tuple[str, str], int]:
    """Return a snapshot of active sandbox counts per ``(provider, org_key)``."""

    return _CONCURRENCY.snapshot()


def _coerce_timeout_seconds(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if not isinstance(value, (int, float, str)):
        return None
    try:
        parsed = float(value)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def resolve_sandbox_timeout_seconds(
    settings: Settings | None = None, explicit: float | None = None
) -> float:
    """Resolve the sandbox timeout: explicit override -> settings -> constant."""

    resolved = _coerce_timeout_seconds(explicit)
    if resolved is not None:
        return resolved
    if settings is not None:
        resolved = _coerce_timeout_seconds(settings.sandbox_timeout_seconds)
        if resolved is not None:
            return resolved
    return SANDBOX_TIMEOUT_SECONDS


def _org_key(request: SandboxRunRequest) -> str:
    return str(request.org_id) if request.org_id is not None else "default"


# ===========================================================================
# Validation, language presets, output helpers
# ===========================================================================
def _normalize_relative_path(path: str) -> str:
    if not isinstance(path, str):
        raise SandboxInputError("path must be a string")
    value = path.strip()
    if not value:
        raise SandboxInputError("path must not be empty")
    if "\x00" in value or "\\" in value:
        raise SandboxInputError(f"unsafe path: {path!r}")
    if value.startswith("/") or PureWindowsPath(value).drive:
        raise SandboxInputError(f"path must be repo-relative: {path!r}")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise SandboxInputError(f"path must stay inside the checkout: {path!r}")
    return PurePosixPath(*parts).as_posix()


def _normalize_language(language: str | None) -> str:
    value = (language or "python").strip().lower()
    if value not in SUPPORTED_LANGUAGES:
        raise SandboxInputError(
            f"unsupported sandbox language {language!r}; expected one of "
            f"{sorted(SUPPORTED_LANGUAGES)}"
        )
    return value


def validate_sandbox_request(request: SandboxRunRequest) -> str:
    """Validate the request and return the normalized repo-relative test path."""

    test_path = _normalize_relative_path(request.regression_test_path)
    _normalize_language(request.language)
    checkout = Path(request.checkout)
    if not checkout.exists() or not checkout.is_dir():
        raise SandboxInputError(f"checkout directory does not exist: {checkout}")
    if not isinstance(request.unified_diff, str) or not request.unified_diff.strip():
        raise SandboxInputError("unified_diff must not be empty")
    if (
        not isinstance(request.regression_test_code, str)
        or not request.regression_test_code.strip()
    ):
        raise SandboxInputError("regression_test_code must not be empty")
    return test_path


def build_regression_command(request: SandboxRunRequest, test_path: str) -> list[str]:
    """Return the argv used to run only the generated regression test."""

    language = _normalize_language(request.language)
    if language == "python":
        return ["python3", "-m", "pytest", "-q", "-x", test_path]
    if language == "node":
        test_command = (request.test_command or "").strip()
        if "vitest" in test_command:
            return ["npx", "--no-install", "vitest", "run", test_path]
        return ["npm", "test", "--", test_path]
    # Go: target the package containing the regression test, and narrow to the
    # generated Test function when one can be identified.
    parent = PurePosixPath(test_path).parent.as_posix()
    package = "." if parent in {"", "."} else f"./{parent}"
    match = _GO_TEST_FUNC_RE.search(request.regression_test_code)
    if match is not None:
        return ["go", "test", package, "-run", f"^{match.group(1)}$", "-count=1"]
    return ["go", "test", package, "-count=1"]


def build_existing_command(request: SandboxRunRequest, test_path: str) -> list[str]:
    """Return the argv used to run existing tests (excluding the regression test)."""

    language = _normalize_language(request.language)
    custom = (request.test_command or "").strip()
    if custom:
        return ["/bin/sh", "-c", custom]
    if language == "python":
        return ["python3", "-m", "pytest", "-q", f"--ignore={test_path}"]
    if language == "node":
        return ["npm", "test"]
    return ["go", "test", "./..."]


_PYTEST_RUNNER_MISSING_RE = re.compile(
    r"\bno module named ['\"]?(?:pytest|_pytest|pluggy)\b",
    re.IGNORECASE,
)
_MODULE_NOT_FOUND_RE = re.compile(r"\bModuleNotFoundError\b")
_RUNNER_COMMAND_MISSING_RE = re.compile(
    r"\b(?:python3?(?:\.\d+)?|pytest|node|npm|npx|go)\b"
    r"[^\n]{0,60}\b(?:command not found|not found|no such file or directory)\b",
    re.IGNORECASE,
)
_PYTEST_COLLECTION_ERROR_RE = re.compile(
    r"(?:error collecting|errors during collection|error during collection)",
    re.IGNORECASE,
)


def _red_environment_error(result: CommandResult, language: str) -> str | None:
    """Return a clear reason when the red run failed before tests could execute.

    Missing runners/dependencies, shell ``127`` errors, and pytest usage/collection
    errors must never be mistaken for a reproduced test failure.
    """

    output = "\n".join(part for part in (result.stderr, result.stdout) if part).strip()
    detail = _failure_detail(result, max_bytes=300)

    if result.returncode == 127:
        return f"test runner command was not found (exit code 127): {detail}"
    if _PYTEST_RUNNER_MISSING_RE.search(output):
        return f"required test dependency is missing: {detail}"
    if _RUNNER_COMMAND_MISSING_RE.search(output):
        return f"test runner command is unavailable: {detail}"

    if language == "python":
        if _PYTEST_COLLECTION_ERROR_RE.search(output):
            return (
                f"pytest error during collection before tests ran "
                f"(exit code {result.returncode}): {detail}"
            )
        if result.returncode == 2:
            return f"pytest execution was interrupted (exit code 2): {detail}"
        if result.returncode == 3:
            return f"pytest internal error (exit code 3): {detail}"
        if result.returncode == 4:
            if _MODULE_NOT_FOUND_RE.search(output):
                return (
                    "pytest could not import a required module "
                    f"(ModuleNotFoundError, exit code 4): {detail}"
                )
            return f"pytest usage error (exit code 4): {detail}"
        if result.returncode == 5:
            return f"pytest collected no tests (exit code 5): {detail}"
    return None


def _red_is_effective(exit_code: int, language: str) -> bool:
    """Whether a nonzero regression exit code proves the regression test failed."""

    if exit_code == 0:
        return False
    if language == "python" and exit_code in {2, 3, 4, 5}:
        # pytest exit 2/3 = interrupted/internal error, 4 = usage error,
        # 5 = no tests collected; none prove the generated test failed.
        return False
    return True


def _existing_passed(exit_code: int, language: str) -> bool:
    if exit_code == 0:
        return True
    # pytest exits 5 when there are no existing tests at all; no regression.
    return language == "python" and exit_code == 5


def _record_stage(
    buffers: _OutputBuffers,
    stage: str,
    result: CommandResult,
) -> None:
    if result.stdout.strip():
        buffers.stdout.append(f"=== {stage} stdout ===\n{result.stdout.rstrip()}")
    if result.stderr.strip():
        buffers.stderr.append(f"=== {stage} stderr ===\n{result.stderr.rstrip()}")


def _failure_detail(result: CommandResult, *, max_bytes: int = 2000) -> str:
    """Return a bounded, scrubbed hint for a failed container command."""

    stderr = strip_pytest_warning_noise(result.stderr or "").strip()
    stdout = strip_pytest_warning_noise(result.stdout or "").strip()
    detail = "\n".join(part for part in (stderr, stdout) if part)
    if not detail:
        return f"exit code {result.returncode} (no output)"
    return format_failure_excerpt(scrub_text(detail), max_bytes=max_bytes)


def _finalize_result(
    *,
    state: _StageOutcome,
    buffers: _OutputBuffers,
    started: float,
    provider: SandboxProvider,
) -> SandboxRunResult:
    # Bound first so secret/PII scrubbing never runs over unbounded container output,
    # then re-bound in case a redaction changed the byte length.
    stdout = truncate_output(
        scrub_text(truncate_output(strip_pytest_warning_noise("\n".join(buffers.stdout))))
    )
    stderr = truncate_output(
        scrub_text(truncate_output(strip_pytest_warning_noise("\n".join(buffers.stderr))))
    )
    return SandboxRunResult(
        red_before_pass=state.red_before_pass,
        green_after_pass=state.green_after_pass,
        existing_tests_pass=state.existing_tests_pass,
        stdout=stdout,
        stderr=stderr,
        duration_sec=max(0.0, time.perf_counter() - started),
        provider=provider,
        environment_error=(
            scrub_text(state.environment_error)[:1000] if state.environment_error else None
        ),
    )


# ===========================================================================
# Default Docker subprocess executor
# ===========================================================================
class SubprocessCommandExecutor:
    """Run a local command (e.g. ``docker``) with a strict timeout."""

    async def __call__(
        self,
        args: Sequence[str],
        *,
        timeout: float,  # noqa: ASYNC109
    ) -> CommandResult:
        try:
            process = await asyncio.create_subprocess_exec(  # noqa: S603
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise SandboxUnavailableError(
                f"Sandbox command is UNAVAILABLE: {args[0]!r} was not found"
            ) from exc
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Sandbox command is UNAVAILABLE: {type(exc).__name__}: {exc}"
            ) from exc

        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(), timeout=max(0.001, float(timeout))
            )
        except BaseException:
            if process.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    process.kill()
                with contextlib.suppress(Exception):
                    await process.wait()
            raise
        return CommandResult(
            returncode=int(process.returncode if process.returncode is not None else 1),
            stdout=stdout_bytes.decode("utf-8", errors="replace"),
            stderr=stderr_bytes.decode("utf-8", errors="replace"),
        )


# ===========================================================================
# Hardened local Docker sandbox
# ===========================================================================
class HardenedDockerSandbox:
    """Hardened, network-isolated local Docker sandbox runner."""

    provider = SandboxProvider.DOCKER

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        image: str | None = None,
        timeout_seconds: float | None = None,
        executor: CommandExecutor | None = None,
        max_concurrent_sandboxes: int | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.image = image or self.settings.sentinelos_docker_image or DOCKER_IMAGE_DEFAULT
        self.timeout_seconds = resolve_sandbox_timeout_seconds(self.settings, timeout_seconds)
        self.install_deps = bool(self.settings.sandbox_install_deps)
        self.install_timeout_seconds = float(self.settings.sandbox_install_timeout_seconds)
        self._executor: CommandExecutor = executor or SubprocessCommandExecutor()
        self.max_concurrent_sandboxes = max_concurrent_sandboxes

    def _effective_timeout(self, request: SandboxRunRequest) -> float:
        override = _coerce_timeout_seconds(request.timeout_seconds)
        return override if override is not None else self.timeout_seconds

    def _effective_limit(self, request: SandboxRunRequest) -> int:
        if self.max_concurrent_sandboxes is not None:
            return max(1, int(self.max_concurrent_sandboxes))
        return max(1, int(request.max_concurrent_sandboxes or 2))

    def build_run_args(
        self,
        request: SandboxRunRequest,
        container_name: str,
        input_dir: Path,
        *,
        timeout_seconds: float | None = None,
    ) -> list[str]:
        """Build the hardened ``docker run`` argv (all limits applied)."""

        checkout = Path(request.checkout).resolve()
        input_root = Path(input_dir).resolve()
        effective_timeout = _coerce_timeout_seconds(timeout_seconds) or self._effective_timeout(
            request
        )
        sleep_seconds = max(1, int(effective_timeout) + 5)
        return [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            container_name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--cpus=1",
            "--memory=512m",
            "--pids-limit=64",
            f"--user={DOCKER_USER}",
            "--tmpfs",
            DOCKER_TMPFS_TMP,
            "--tmpfs",
            DOCKER_TMPFS_WORKSPACE,
            "--workdir",
            DOCKER_WORKSPACE,
            "-e",
            "HOME=/tmp",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            # Make console-script test runners such as `pytest -q` import the
            # in-container workspace package (sys.path[0] would otherwise be
            # /usr/local/bin, not /workspace).
            f"PYTHONPATH={DOCKER_WORKSPACE}",
            "-v",
            f"{checkout}:{DOCKER_SOURCE_MOUNT}:ro",
            "-v",
            f"{input_root}:{DOCKER_INPUT_MOUNT}:ro",
            self.image,
            "sleep",
            str(sleep_seconds),
        ]

    @staticmethod
    def _exec_args(
        container_name: str,
        command: Sequence[str],
        *,
        env: dict[str, str] | None = None,
    ) -> list[str]:
        args: list[str] = ["docker", "exec"]
        if env:
            for key, value in env.items():
                args.extend(["-e", f"{key}={value}"])
        args.extend(["-w", DOCKER_WORKSPACE, container_name, *command])
        return args

    @staticmethod
    def _write_input_dir(request: SandboxRunRequest) -> Path:
        input_dir = Path(tempfile.mkdtemp(prefix="sentinelos-sandbox-input-"))
        try:
            # The container runs as UID 10001, not the host process UID, and
            # mkdtemp creates 0700 directories. Make the read-only bind mount
            # traversable/readable by the sandbox user without making it writable.
            input_dir.chmod(0o755)
            patch_file = input_dir / "patch.diff"
            patch_file.write_text(request.unified_diff, encoding="utf-8")
            test_file = input_dir / "regression_test"
            test_file.write_text(request.regression_test_code, encoding="utf-8")
            script_source = (
                Path(__file__).with_name("sandbox_apply_patch.py").read_text(encoding="utf-8")
            )
            script_file = input_dir / "apply_patch.py"
            script_file.write_text(script_source, encoding="utf-8")
            for file_path in (patch_file, test_file, script_file):
                file_path.chmod(0o644)
        except Exception:
            shutil.rmtree(input_dir, ignore_errors=True)
            raise
        return input_dir

    async def run_red_green(self, request: SandboxRunRequest) -> SandboxRunResult:
        test_path = validate_sandbox_request(request)
        language = _normalize_language(request.language)
        limit = self._effective_limit(request)
        org_key = _org_key(request)
        if not _CONCURRENCY.try_acquire(self.provider.value, org_key, limit):
            raise SandboxConcurrencyError(
                f"Sandbox concurrency limit reached for organization ({limit} active max)"
            )

        started = time.perf_counter()
        timeout_seconds = self._effective_timeout(request)
        state = _StageOutcome()
        buffers = _OutputBuffers()
        container_name = (
            f"sentinelos-sandbox-{request.incident_id.hex[:12]}-{request.attempt_number}-"
            f"{uuid4().hex[:8]}"
        )
        input_dir: Path | None = None
        deadline = started + timeout_seconds
        cleanup_args = ["docker", "rm", "-f", container_name]

        try:
            try:
                input_dir = self._write_input_dir(request)
                run_args = self.build_run_args(
                    request,
                    container_name,
                    input_dir,
                    timeout_seconds=timeout_seconds,
                )
                async with asyncio.timeout(timeout_seconds):
                    run_result = await self._executor(
                        run_args, timeout=max(0.001, deadline - time.perf_counter())
                    )
                    if run_result.returncode != 0:
                        detail = (run_result.stderr or run_result.stdout or "").strip()
                        raise SandboxUnavailableError(
                            "Docker sandbox is UNAVAILABLE: "
                            f"{scrub_text(detail)[:1000] or 'docker run failed'}"
                        )
                    await self._execute_docker_stages(
                        request=request,
                        container_name=container_name,
                        test_path=test_path,
                        language=language,
                        state=state,
                        buffers=buffers,
                        deadline=deadline,
                    )
            except TimeoutError:
                buffers.stderr.append(
                    f"=== timeout ===\nSandbox timed out after {timeout_seconds:.1f}s"
                )
            except SandboxUnavailableError:
                raise
            except OSError as exc:
                raise SandboxUnavailableError(
                    f"Docker sandbox is UNAVAILABLE: {type(exc).__name__}: {exc}"
                ) from exc
        finally:
            with contextlib.suppress(BaseException):
                await asyncio.shield(
                    self._executor(
                        cleanup_args,
                        timeout=min(CLEANUP_TIMEOUT_SECONDS, max(1.0, timeout_seconds)),
                    )
                )
            if input_dir is not None:
                shutil.rmtree(input_dir, ignore_errors=True)
            _CONCURRENCY.release(self.provider.value, org_key)

        return _finalize_result(
            state=state,
            buffers=buffers,
            started=started,
            provider=SandboxProvider.DOCKER,
        )

    async def _execute_docker_stages(
        self,
        *,
        request: SandboxRunRequest,
        container_name: str,
        test_path: str,
        language: str,
        state: _StageOutcome,
        buffers: _OutputBuffers,
        deadline: float,
    ) -> None:
        async def run_command(command: Sequence[str], *, env: dict[str, str] | None = None):
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError("sandbox timeout exceeded")
            args = self._exec_args(container_name, command, env=env)
            return await self._executor(args, timeout=remaining)

        # ---- Red: unpatched checkout + regression test must FAIL -----------
        setup_red = await run_command(
            ["/bin/sh", "-c", _DOCKER_RED_SETUP_SCRIPT],
            env={"SENTINELOS_TEST_PATH": test_path},
        )
        if setup_red.returncode != 0:
            detail = _failure_detail(setup_red)
            _record_stage(buffers, "red-setup", setup_red)
            buffers.stderr.append(
                "=== red-setup ===\n"
                f"Failed to prepare sandbox workspace (exit {setup_red.returncode}): {detail}"
            )
            return

        # ---- Dependency bootstrap (inside /workspace, before red) ----------
        async def run_bootstrap_command(
            command: Sequence[str],
            *,
            timeout: float,  # noqa: ASYNC109
            env: dict[str, str] | None = None,
        ) -> CommandResult:
            args = self._exec_args(container_name, command, env=env)
            return await self._executor(args, timeout=timeout)

        bootstrap = await _bootstrap_python_dependencies(
            checkout=Path(request.checkout),
            language=language,
            install_deps=self.install_deps,
            install_timeout_seconds=self.install_timeout_seconds,
            deadline=deadline,
            execute=run_bootstrap_command,
            state=state,
            buffers=buffers,
        )
        if not bootstrap.proceed:
            return
        fallback_env = (
            {"PYTHONPATH": bootstrap.fallback_pythonpath} if bootstrap.fallback_pythonpath else None
        )
        if bootstrap.installed or bootstrap.fallback_pythonpath:
            probe_remaining = deadline - time.perf_counter()
            if probe_remaining <= 0:
                probe_result = CommandResult(returncode=1, stderr="pytest --version timed out")
            else:
                try:
                    async with asyncio.timeout(probe_remaining):
                        probe_result = await run_bootstrap_command(
                            ["python3", "-m", "pytest", "--version"],
                            timeout=probe_remaining,
                            env=fallback_env,
                        )
                except TimeoutError:
                    probe_result = CommandResult(returncode=1, stderr="pytest --version timed out")
            _record_stage(buffers, "dependency-probe", probe_result)
            if probe_result.returncode != 0:
                environment_error = _pytest_unavailable_after_install_error(probe_result)
                state.red_before_pass = False
                state.environment_error = environment_error
                buffers.stderr.append(
                    f"=== dependency-install ===\nSandbox environment error: {environment_error}"
                )
                return

        red_result = await run_command(
            build_regression_command(request, test_path),
            env=fallback_env,
        )
        _record_stage(buffers, "red", red_result)
        environment_error = _red_environment_error(red_result, language)
        if environment_error is not None:
            state.red_before_pass = False
            state.environment_error = environment_error
            buffers.stderr.append(
                "=== red-environment ===\n"
                f"Sandbox environment error: {environment_error}. "
                "The regression test did not run; refusing to count it as a reproduced failure."
            )
            return
        if not _red_is_effective(red_result.returncode, language):
            state.red_before_pass = False
            buffers.stderr.append(
                "=== red ===\nRegression test did not fail before the patch "
                f"(exit code {red_result.returncode}); ineffective regression test"
            )
            return
        state.red_before_pass = True

        # ---- Green: apply exact patch, regression test must PASS -----------
        setup_green = await run_command(
            ["/bin/sh", "-c", _DOCKER_GREEN_SETUP_SCRIPT],
            env={"SENTINELOS_TEST_PATH": test_path},
        )
        if setup_green.returncode != 0:
            detail = _failure_detail(setup_green)
            _record_stage(buffers, "green-setup", setup_green)
            state.green_after_pass = False
            buffers.stderr.append(
                "=== green-setup ===\n"
                f"Failed to apply patch in sandbox (exit {setup_green.returncode}): {detail}"
            )
            return

        green_result = await run_command(
            build_regression_command(request, test_path),
            env=fallback_env,
        )
        _record_stage(buffers, "green", green_result)
        state.green_after_pass = green_result.returncode == 0
        if not state.green_after_pass:
            detail = _failure_detail(green_result)
            buffers.stderr.append(
                "=== green ===\n"
                f"Regression test failed after patch (exit {green_result.returncode}): {detail}"
            )
            return

        # ---- Existing tests must still PASS --------------------------------
        existing_result = await run_command(
            build_existing_command(request, test_path),
            env=fallback_env,
        )
        _record_stage(buffers, "existing", existing_result)
        state.existing_tests_pass = _existing_passed(existing_result.returncode, language)
        if not state.existing_tests_pass:
            detail = _failure_detail(existing_result)
            buffers.stderr.append(
                "=== existing ===\n"
                f"Existing tests failed (exit {existing_result.returncode}): {detail}"
            )


# ===========================================================================
# Daytona burst-only cloud sandbox
# ===========================================================================
@dataclass(slots=True)
class _UploadedFile:
    remote_path: str
    content: bytes


def _collect_checkout_uploads(checkout: Path) -> list[tuple[str, bytes]]:
    """Collect bounded, minimal source files from the checkout for upload."""

    files: list[tuple[str, bytes]] = []
    total_bytes = 0
    root = checkout.resolve()
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in _SKIP_UPLOAD_DIRS and not (current_path / name).is_symlink()
        )
        for filename in sorted(filenames):
            file_path = current_path / filename
            if file_path.is_symlink():
                continue
            lower = filename.lower()
            if filename in _SKIP_UPLOAD_FILES or filename.startswith(".env"):
                continue
            if lower.endswith(_SENSITIVE_SUFFIXES):
                continue
            try:
                size = file_path.stat().st_size
            except OSError as exc:
                raise SandboxInputError(f"cannot stat checkout file {file_path}: {exc}") from exc
            if size > MAX_UPLOAD_FILE_BYTES:
                raise SandboxInputError(
                    f"checkout file exceeds Daytona upload limit ({MAX_UPLOAD_FILE_BYTES} bytes): "
                    f"{file_path.relative_to(root).as_posix()}"
                )
            if len(files) >= MAX_UPLOAD_FILES or total_bytes + size > MAX_UPLOAD_TOTAL_BYTES:
                raise SandboxInputError(
                    "checkout exceeds Daytona sandbox upload limits "
                    f"(files<={MAX_UPLOAD_FILES}, bytes<={MAX_UPLOAD_TOTAL_BYTES})"
                )
            try:
                content = file_path.read_bytes()
            except OSError as exc:
                raise SandboxInputError(f"cannot read checkout file {file_path}: {exc}") from exc
            total_bytes += len(content)
            files.append((file_path.relative_to(root).as_posix(), content))
    return files


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class DaytonaSandbox:
    """Burst-only Daytona cloud sandbox runner.

    A sandbox is created **only** when :meth:`run_red_green` is called after the
    patch and regression test have already been generated. It is never kept
    alive during LLM inference and is always stopped and deleted in ``finally``.
    """

    provider = SandboxProvider.DAYTONA

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        api_key: str | None = None,
        image: str | None = None,
        snapshot: str | None = None,
        timeout_seconds: float | None = None,
        max_concurrent_sandboxes: int | None = None,
        client: Any | None = None,
        client_factory: Any | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        if api_key is None:
            api_key = self.settings.daytona_api_key.get_secret_value()
        self._api_key = (api_key or "").strip()
        self.image = image or DAYTONA_DEFAULT_IMAGE
        self.snapshot = (
            snapshot if snapshot is not None else self.settings.daytona_snapshot
        ).strip()
        self.timeout_seconds = resolve_sandbox_timeout_seconds(self.settings, timeout_seconds)
        self.install_deps = bool(self.settings.sandbox_install_deps)
        self.install_timeout_seconds = float(self.settings.sandbox_install_timeout_seconds)
        self.max_concurrent_sandboxes = max_concurrent_sandboxes
        self._injected_client = client
        self._client_factory = client_factory

    def _effective_timeout(self, request: SandboxRunRequest) -> float:
        override = _coerce_timeout_seconds(request.timeout_seconds)
        return override if override is not None else self.timeout_seconds

    def _effective_limit(self, request: SandboxRunRequest) -> int:
        if self.max_concurrent_sandboxes is not None:
            return max(1, int(self.max_concurrent_sandboxes))
        return max(1, int(request.max_concurrent_sandboxes or 2))

    def _build_create_params(self, request: SandboxRunRequest, *, timeout_seconds: float) -> Any:
        # A hard auto-stop must never fire before the configured wall-clock timeout.
        auto_stop_minutes = max(DAYTONA_AUTO_STOP_MINUTES, int(math.ceil(timeout_seconds / 60.0)))
        kwargs: dict[str, Any] = {
            "auto_stop_interval": auto_stop_minutes,
            "ephemeral": True,
            "labels": {
                "sentinelos": "sandbox",
                "incident_id": str(request.incident_id),
                "attempt": str(request.attempt_number),
            },
        }
        installs_python_dependencies = (
            self.install_deps
            and _normalize_language(request.language) == "python"
            and detect_python_dependency_plan(Path(request.checkout)).has_dependencies
        )
        if not installs_python_dependencies:
            kwargs["network_block_all"] = True
        # When dependency bootstrap is needed, omit both network_block_all and
        # domain_allow_list. Some Daytona tiers enforce network policy at the
        # platform level and reject sandbox-level domainAllowList overrides;
        # pip then uses whatever tier-level egress the account provides.
        if self.snapshot:
            try:
                import warnings

                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    from daytona_sdk import CreateSandboxFromSnapshotParams

                return CreateSandboxFromSnapshotParams(snapshot=self.snapshot, **kwargs)
            except ImportError:
                from types import SimpleNamespace

                return SimpleNamespace(snapshot=self.snapshot, **kwargs)
        kwargs["image"] = self.image
        try:
            import warnings

            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                from daytona_sdk import CreateSandboxFromImageParams

            return CreateSandboxFromImageParams(**kwargs)
        except ImportError:
            from types import SimpleNamespace

            return SimpleNamespace(**kwargs)

    async def _get_client(self) -> tuple[Any, bool]:
        if self._injected_client is not None:
            return self._injected_client, False
        if self._client_factory is not None:
            created = self._client_factory(self._api_key)
            client = await _maybe_await(created)
            return client, True
        try:
            from daytona_sdk import AsyncDaytona, DaytonaConfig
        except ImportError as exc:
            raise SandboxUnavailableError(
                "Daytona sandbox is UNAVAILABLE: daytona-sdk is not installed "
                "(install the 'daytona' extra)"
            ) from exc
        try:
            return AsyncDaytona(DaytonaConfig(api_key=self._api_key)), True
        except Exception as exc:
            raise SandboxUnavailableError(
                f"Daytona sandbox is UNAVAILABLE: {type(exc).__name__}: {scrub_text(str(exc))}"
            ) from exc

    async def _execute_sandbox_command(
        self,
        sandbox: Any,
        command: str,
        *,
        cwd: str,
        timeout: int,  # noqa: ASYNC109
        env: dict[str, str] | None = None,
    ) -> CommandResult:
        if env:
            prefix = " ".join(f"{key}={shlex.quote(value)}" for key, value in sorted(env.items()))
            command = f"{prefix} {command}"
        response = await _maybe_await(sandbox.process.exec(command, cwd=cwd, timeout=timeout))
        exit_code = getattr(response, "exit_code", None)
        if exit_code is None:
            extra = getattr(response, "additional_properties", None)
            if isinstance(extra, dict):
                exit_code = extra.get("code")
        stdout = str(getattr(response, "result", "") or "")
        artifacts = getattr(response, "artifacts", None)
        if not stdout and artifacts is not None:
            stdout = str(getattr(artifacts, "stdout", "") or "")
        stderr = str(getattr(response, "stderr", "") or "")
        returncode = int(exit_code) if exit_code is not None else 1
        if returncode != 0 and not stderr:
            stderr = stdout
        return CommandResult(returncode=returncode, stdout=stdout, stderr=stderr)

    async def run_red_green(self, request: SandboxRunRequest) -> SandboxRunResult:
        test_path = validate_sandbox_request(request)
        language = _normalize_language(request.language)
        has_injected_client = self._injected_client is not None or self._client_factory is not None
        if not self._api_key and not has_injected_client:
            raise SandboxUnavailableError(
                "Daytona sandbox is UNAVAILABLE: DAYTONA_API_KEY is not configured"
            )

        limit = self._effective_limit(request)
        org_key = _org_key(request)
        if not _CONCURRENCY.try_acquire(self.provider.value, org_key, limit):
            raise SandboxConcurrencyError(
                f"Daytona sandbox concurrency limit reached for organization ({limit} active max)"
            )

        started = time.perf_counter()
        timeout_seconds = self._effective_timeout(request)
        deadline = started + timeout_seconds
        state = _StageOutcome()
        buffers = _OutputBuffers()
        client: Any | None = None
        own_client = False
        sandbox: Any | None = None

        try:
            try:
                async with asyncio.timeout(timeout_seconds):
                    client, own_client = await self._get_client()
                    if own_client is not None and client is None:  # pragma: no cover
                        raise SandboxUnavailableError(
                            "Daytona sandbox is UNAVAILABLE: no client configured"
                        )
                    params = self._build_create_params(request, timeout_seconds=timeout_seconds)
                    try:
                        sandbox = await _maybe_await(client.create(params))
                    except Exception as exc:
                        raise SandboxUnavailableError(
                            "Daytona sandbox is UNAVAILABLE: "
                            f"{type(exc).__name__}: {scrub_text(str(exc))}"
                        ) from exc
                    if sandbox is None:
                        raise SandboxUnavailableError(
                            "Daytona sandbox is UNAVAILABLE: create returned no sandbox"
                        )
                    await self._execute_daytona_stages(
                        request=request,
                        sandbox=sandbox,
                        test_path=test_path,
                        language=language,
                        state=state,
                        buffers=buffers,
                        timeout_seconds=timeout_seconds,
                        deadline=deadline,
                    )
            except TimeoutError:
                buffers.stderr.append(
                    f"=== timeout ===\nDaytona sandbox timed out after {timeout_seconds:.1f}s"
                )
        finally:
            # Unconditional teardown: stop then delete, even if either step fails.
            if sandbox is not None and client is not None:
                with contextlib.suppress(Exception):
                    await asyncio.shield(_maybe_await(client.stop(sandbox)))
                with contextlib.suppress(Exception):
                    await asyncio.shield(_maybe_await(client.delete(sandbox)))
            if own_client and client is not None:
                close = getattr(client, "close", None)
                if callable(close):
                    with contextlib.suppress(BaseException):
                        await asyncio.shield(_maybe_await(close()))
            _CONCURRENCY.release(self.provider.value, org_key)

        return _finalize_result(
            state=state,
            buffers=buffers,
            started=started,
            provider=SandboxProvider.DAYTONA,
        )

    async def _upload_workspace(
        self,
        sandbox: Any,
        request: SandboxRunRequest,
        *,
        test_path: str,
        workspace_dir: str,
        input_dir: str,
        timeout_seconds: float,
    ) -> None:
        uploads: list[_UploadedFile] = []
        for relative_path, content in _collect_checkout_uploads(Path(request.checkout)):
            uploads.append(_UploadedFile(f"{workspace_dir}/{relative_path}", content))

        # The exact generated regression test always wins over any checkout file.
        uploads.append(
            _UploadedFile(
                f"{workspace_dir}/{test_path}",
                request.regression_test_code.encode("utf-8"),
            )
        )
        uploads.append(
            _UploadedFile(f"{input_dir}/patch.diff", request.unified_diff.encode("utf-8"))
        )
        uploads.append(
            _UploadedFile(
                f"{input_dir}/apply_patch.py",
                Path(__file__).with_name("sandbox_apply_patch.py").read_bytes(),
            )
        )

        directories = sorted(
            {PurePosixPath(upload.remote_path).parent.as_posix() for upload in uploads}
        )
        mkdir_command = "mkdir -p " + " ".join(shlex.quote(path) for path in directories)
        mkdir_result = await self._execute_sandbox_command(
            sandbox,
            mkdir_command,
            cwd="/tmp",  # noqa: S108
            timeout=max(1, int(timeout_seconds)),
        )
        if mkdir_result.returncode != 0:
            raise SandboxUnavailableError(
                "Daytona sandbox is UNAVAILABLE: failed to prepare workspace: "
                f"{scrub_text(mkdir_result.stderr or mkdir_result.stdout)[:500]}"
            )
        for upload in uploads:
            await _maybe_await(sandbox.fs.upload_file(upload.content, upload.remote_path))

    async def _execute_daytona_stages(
        self,
        *,
        request: SandboxRunRequest,
        sandbox: Any,
        test_path: str,
        language: str,
        state: _StageOutcome,
        buffers: _OutputBuffers,
        timeout_seconds: float,
        deadline: float,
    ) -> None:
        sandbox_root = f"/tmp/sentinelos-sandbox-{uuid4().hex[:12]}"  # noqa: S108
        workspace_dir = f"{sandbox_root}/workspace"
        input_dir = f"{sandbox_root}/input"
        await self._upload_workspace(
            sandbox,
            request,
            test_path=test_path,
            workspace_dir=workspace_dir,
            input_dir=input_dir,
            timeout_seconds=timeout_seconds,
        )
        exec_timeout = max(1, int(timeout_seconds))

        # Dependency bootstrap runs once in this disposable sandbox workspace,
        # before red/green verification; both stages reuse the installed deps.
        async def run_bootstrap_command(
            command: Sequence[str],
            *,
            timeout: float,  # noqa: ASYNC109
        ) -> CommandResult:
            return await self._execute_sandbox_command(
                sandbox,
                shlex.join(list(command)),
                cwd=workspace_dir,
                timeout=max(1, int(math.ceil(timeout))),
            )

        bootstrap = await _bootstrap_python_dependencies(
            checkout=Path(request.checkout),
            language=language,
            install_deps=self.install_deps,
            install_timeout_seconds=self.install_timeout_seconds,
            deadline=deadline,
            execute=run_bootstrap_command,
            state=state,
            buffers=buffers,
        )
        if not bootstrap.proceed:
            return
        fallback_env = (
            {"PYTHONPATH": bootstrap.fallback_pythonpath} if bootstrap.fallback_pythonpath else None
        )

        # Verify the Python test runner is available before trusting any red outcome.
        # A missing pytest must fail as an environment error, never as a reproduced bug.
        if language == "python":
            probe_command = shlex.join(["python3", "-m", "pytest", "--version"])
            probe_result = await self._execute_sandbox_command(
                sandbox,
                probe_command,
                cwd=workspace_dir,
                timeout=exec_timeout,
                env=fallback_env,
            )
            _record_stage(buffers, "red-setup", probe_result)
            if probe_result.returncode != 0:
                detail = _failure_detail(probe_result, max_bytes=400)
                if bootstrap.installed or bootstrap.fallback_pythonpath:
                    environment_error = _pytest_unavailable_after_install_error(probe_result)
                else:
                    environment_error = (
                        "Python test runner is unavailable in the Daytona sandbox "
                        f"(`python3 -m pytest --version` exited {probe_result.returncode}): "
                        f"{detail}. Configure DAYTONA_SNAPSHOT with pytest installed."
                    )
                state.red_before_pass = False
                state.environment_error = environment_error
                buffers.stderr.append(
                    f"=== red-environment ===\nSandbox environment error: {environment_error}"
                )
                return

        # ---- Red: unpatched workspace + regression test must FAIL ----------
        red_command = shlex.join(build_regression_command(request, test_path))
        red_result = await self._execute_sandbox_command(
            sandbox,
            red_command,
            cwd=workspace_dir,
            timeout=exec_timeout,
            env=fallback_env,
        )
        _record_stage(buffers, "red", red_result)
        environment_error = _red_environment_error(red_result, language)
        if environment_error is not None:
            state.red_before_pass = False
            state.environment_error = environment_error
            buffers.stderr.append(
                "=== red-environment ===\n"
                f"Sandbox environment error: {environment_error}. "
                "The regression test did not run; refusing to count it as a reproduced failure."
            )
            return
        if not _red_is_effective(red_result.returncode, language):
            state.red_before_pass = False
            buffers.stderr.append(
                "=== red ===\nRegression test did not fail before the patch "
                f"(exit code {red_result.returncode}); ineffective regression test"
            )
            return
        state.red_before_pass = True

        # ---- Green: apply exact patch, rewrite test, regression must PASS --
        apply_command = shlex.join(
            [
                "python3",
                f"{input_dir}/apply_patch.py",
                workspace_dir,
                f"{input_dir}/patch.diff",
            ]
        )
        apply_result = await self._execute_sandbox_command(
            sandbox, apply_command, cwd=workspace_dir, timeout=exec_timeout
        )
        if apply_result.returncode != 0:
            detail = _failure_detail(apply_result)
            _record_stage(buffers, "green-setup", apply_result)
            state.green_after_pass = False
            buffers.stderr.append(
                "=== green-setup ===\n"
                f"Failed to apply patch in sandbox (exit {apply_result.returncode}): {detail}"
            )
            return
        await _maybe_await(
            sandbox.fs.upload_file(
                request.regression_test_code.encode("utf-8"),
                f"{workspace_dir}/{test_path}",
            )
        )

        green_result = await self._execute_sandbox_command(
            sandbox,
            red_command,
            cwd=workspace_dir,
            timeout=exec_timeout,
            env=fallback_env,
        )
        _record_stage(buffers, "green", green_result)
        state.green_after_pass = green_result.returncode == 0
        if not state.green_after_pass:
            return

        # ---- Existing tests must still PASS --------------------------------
        existing_command = shlex.join(build_existing_command(request, test_path))
        existing_result = await self._execute_sandbox_command(
            sandbox,
            existing_command,
            cwd=workspace_dir,
            timeout=exec_timeout,
            env=fallback_env,
        )
        _record_stage(buffers, "existing", existing_result)
        state.existing_tests_pass = _existing_passed(existing_result.returncode, language)


# ===========================================================================
# Explicit unavailable runner + provider factory
# ===========================================================================
@dataclass(frozen=True, slots=True)
class UnavailableSandboxRunner:
    """Runner that always fails cleanly with ``SandboxUnavailableError``."""

    reason: str

    async def run_red_green(self, request: SandboxRunRequest) -> SandboxRunResult:
        del request
        raise SandboxUnavailableError(self.reason)


def create_sandbox_runner(
    settings: Settings | None = None,
    **kwargs: Any,
) -> SandboxRunner:
    """Select the configured sandbox runner or fail cleanly as ``UNAVAILABLE``."""

    active_settings = settings or get_settings()
    provider = (active_settings.sandbox_provider or "").strip().lower()
    if provider == SandboxProvider.DOCKER.value:
        return HardenedDockerSandbox(settings=active_settings, **kwargs)
    if provider == SandboxProvider.DAYTONA.value:
        api_key = active_settings.daytona_api_key.get_secret_value().strip()
        has_client = kwargs.get("client") is not None or kwargs.get("client_factory") is not None
        if not api_key and not has_client:
            raise SandboxUnavailableError(
                "Daytona sandbox is UNAVAILABLE: DAYTONA_API_KEY is not configured"
            )
        return DaytonaSandbox(settings=active_settings, **kwargs)
    raise SandboxUnavailableError(
        f"Sandbox provider is UNAVAILABLE: unsupported SANDBOX_PROVIDER={provider!r}"
    )


build_sandbox_runner = create_sandbox_runner
get_sandbox_runner = create_sandbox_runner


__all__: Sequence[str] = (
    "CLEANUP_TIMEOUT_SECONDS",
    "DOCKER_IMAGE_DEFAULT",
    "DOCKER_INPUT_MOUNT",
    "DOCKER_SOURCE_MOUNT",
    "DOCKER_TMPFS_TMP",
    "DOCKER_USER",
    "DOCKER_WORKSPACE",
    "DAYTONA_AUTO_STOP_MINUTES",
    "DAYTONA_DEFAULT_IMAGE",
    "SANDBOX_TIMEOUT_SECONDS",
    "SUPPORTED_LANGUAGES",
    "CommandExecutor",
    "CommandResult",
    "DaytonaSandbox",
    "HardenedDockerSandbox",
    "SandboxConcurrencyError",
    "SandboxError",
    "SandboxInputError",
    "SandboxRunner",
    "SandboxUnavailableError",
    "SubprocessCommandExecutor",
    "UnavailableSandboxRunner",
    "active_sandbox_counts",
    "build_existing_command",
    "build_regression_command",
    "build_sandbox_runner",
    "create_sandbox_runner",
    "get_sandbox_runner",
    "reset_sandbox_concurrency_state",
    "resolve_sandbox_timeout_seconds",
    "validate_sandbox_request",
)
