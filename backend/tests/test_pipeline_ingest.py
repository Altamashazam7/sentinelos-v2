"""Phase 3 tests: read-only repository helpers, shallow clones, memory, and ingest."""

from __future__ import annotations

import ast
import inspect
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import MemoryOutcome, Organization, RepoMemory, Repository
from app.pipeline import stage_ingest
from app.services import memory, repository
from app.services.repository import (
    GitCommandError,
    InvalidGitRefError,
    RepositoryError,
    RepositoryPathError,
    ShallowCloneError,
)
from app.settings import get_settings

# ===========================================================================
# Test data (constructed to look like secrets; never real credentials)
# ===========================================================================
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_" + "a1B2" * 9
OPENAI_KEY = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
EMAIL = "alice.smith@example.com"
BEARER_VALUE = "abc123XYZ789secret"
FAKE_CLONE_TOKEN = "ghs_SuperSecret/Token+1234567890=="


# ===========================================================================
# Helpers and fixtures
# ===========================================================================
def run_git(cwd: Path, *args: str) -> str:
    completed = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert completed.returncode == 0, (
        f"git {' '.join(args)} failed ({completed.returncode}): {completed.stderr}"
    )
    return completed.stdout


def init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    run_git(path, "init", "--initial-branch=main")
    run_git(path, "config", "user.name", "Sentinel Tester")
    run_git(path, "config", "user.email", "tester@example.invalid")
    run_git(path, "config", "commit.gpgsign", "false")


def commit_all(path: Path, message: str) -> str:
    run_git(path, "add", ".")
    run_git(path, "commit", "-m", message)
    return run_git(path, "rev-parse", "HEAD").strip()


def create_dir_link(link: Path, target: Path) -> None:
    """Create a directory symlink (POSIX) or junction (Windows)."""

    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    if os.name == "nt":
        completed = subprocess.run(  # noqa: S603
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode == 0 and link.exists():
            return
        pytest.skip(f"cannot create directory link on this host: {completed.stderr.strip()}")
    pytest.skip("cannot create directory symlink on this host")


def remove_dir_link(link: Path) -> None:
    """Remove a symlink/junction without deleting the target contents."""

    try:
        if link.is_symlink():
            link.unlink()
            return
    except OSError:
        pass
    try:
        os.rmdir(link)
    except OSError:
        pass


@pytest.fixture
def repo_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    root = tmp_path / "repos"
    root.mkdir(parents=True)
    monkeypatch.setenv("SENTINELOS_REPOSITORY_ROOT", str(root))
    get_settings.cache_clear()
    return root


@pytest.fixture
def git_checkout(repo_root: Path) -> dict[str, Any]:
    checkout = repo_root / "checkout"
    init_git_repo(checkout)
    (checkout / "app").mkdir()
    (checkout / "tests").mkdir()

    charges = checkout / "app" / "charges.py"
    charges.write_text(
        "def charge(amount):\n    return int(amount)\n",
        encoding="utf-8",
    )
    (checkout / "app" / "api.py").write_text(
        "from app.charges import charge\n\n\ndef handler():\n    return charge(None)\n",
        encoding="utf-8",
    )
    (checkout / "tests" / "test_charges.py").write_text(
        "from app.charges import charge\n\n\ndef test_charge_handler():\n    assert charge(1) == 1\n",
        encoding="utf-8",
    )
    (checkout / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["httpx>=0.27"]\n'
        f"# owner: {EMAIL}\n# token {GITHUB_TOKEN}\n",
        encoding="utf-8",
    )
    (checkout / "package.json").write_text(
        '{"name":"demo","description":"key ' + AWS_KEY + '","dependencies":{"express":"^4.0.0"}}\n',
        encoding="utf-8",
    )
    (checkout / "requirements.txt").write_text("httpx==0.27.0\n", encoding="utf-8")
    (checkout / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
    (checkout / "README.md").write_text("# Demo\n\nCharge handler service.\n", encoding="utf-8")
    c1 = commit_all(checkout, "feat: charge handler, tests, manifests, docs")

    charges.write_text(
        "from decimal import Decimal\n\n\n"
        "def charge(amount):\n"
        "    if amount is None:\n"
        '        raise ValueError("missing amount")\n'
        "    return Decimal(amount)\n",
        encoding="utf-8",
    )
    run_git(checkout, "add", "app/charges.py")
    run_git(checkout, "commit", "-m", "fix: validate charge amount")
    c2 = run_git(checkout, "rev-parse", "HEAD").strip()

    (checkout / "README.md").write_text("# Demo\n\nUpdated docs.\n", encoding="utf-8")
    run_git(checkout, "add", "README.md")
    run_git(checkout, "commit", "-m", "docs: update readme")
    c3 = run_git(checkout, "rev-parse", "HEAD").strip()

    charges.write_text(
        charges.read_text(encoding="utf-8") + "# rotation note\n",
        encoding="utf-8",
    )
    run_git(checkout, "add", "app/charges.py")
    run_git(checkout, "commit", "-m", f"chore: rotate {AWS_KEY} for bob@example.org")
    c4 = run_git(checkout, "rev-parse", "HEAD").strip()
    return {
        "root": repo_root,
        "checkout": checkout,
        "c1": c1,
        "c2": c2,
        "c3": c3,
        "c4": c4,
    }


# ===========================================================================
# Repository path containment (traversal, absolute escapes, symlink escapes)
# ===========================================================================
def test_ensure_within_root_accepts_inside_and_rejects_escapes(repo_root: Path) -> None:
    checkout = repo_root / "checkout"
    checkout.mkdir()
    outside = repo_root.parent / "outside"
    outside.mkdir()
    outside_secret = outside / "secret.txt"
    outside_secret.write_text("OUTSIDE_SECRET", encoding="utf-8")

    inside = repository.ensure_within_root(repo_root, "checkout/inside.txt")
    assert inside == (checkout / "inside.txt").resolve()
    assert repository.validate_repository_root(repo_root) == repo_root.resolve()

    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, "../outside/secret.txt")
    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, "..\\outside\\secret.txt")
    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, outside_secret)
    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, str(outside_secret))
    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, "")
    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, "checkout/ok\x00.txt")
    with pytest.raises(RepositoryPathError):
        repository.ensure_within_root(repo_root, repo_root, allow_root=False)
    with pytest.raises(RepositoryPathError):
        repository.validate_repository_root(repo_root / "missing-root")


def test_ensure_within_root_accepts_valid_absolute_posix_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Simulate POSIX path rules on any host (including Windows).

    Regression: ``PureWindowsPath('/tmp/...').root`` is ``'\\\\'``, which used to
    reject every valid POSIX absolute path under ``root`` on Linux, even when
    ``root`` and ``candidate`` were identical.
    """

    root = "/tmp/pytest-of-runner/pytest-0/test_valid_proposal_passes_gua0/checkout"
    outside = "/tmp/pytest-of-runner/pytest-0/outside/secret.txt"

    class SimulatedPosixPath(PurePosixPath):
        existing_dirs = frozenset({root, "/"})

        def resolve(self, strict: bool = False) -> SimulatedPosixPath:
            del strict
            return type(self)(self)

        def exists(self) -> bool:
            return str(self) in self.existing_dirs

        def is_dir(self) -> bool:
            return str(self) in self.existing_dirs

        def expanduser(self) -> SimulatedPosixPath:
            return self

    monkeypatch.setattr(repository, "Path", SimulatedPosixPath)
    monkeypatch.setattr(repository, "os", SimpleNamespace(name="posix"))

    # Same path as root, absolute path inside root, and relative path all work.
    assert repository.ensure_within_root(root, root) == PurePosixPath(root)
    candidate = f"{root}/app.py"
    assert repository.ensure_within_root(root, candidate) == PurePosixPath(candidate)
    assert repository.ensure_within_root(root, "app.py") == PurePosixPath(candidate)
    # POSIX root itself is a valid absolute root directory.
    assert repository.ensure_within_root("/", "/tmp/file.py") == PurePosixPath("/tmp/file.py")

    with pytest.raises(RepositoryPathError, match="traversal"):
        repository.ensure_within_root(root, f"{root}/../outside/secret.txt")
    with pytest.raises(RepositoryPathError, match="resolves outside"):
        repository.ensure_within_root(root, outside)
    with pytest.raises(RepositoryPathError, match="resolves outside"):
        repository.ensure_within_root(root, root, allow_root=False)
    with pytest.raises(RepositoryPathError, match="NUL"):
        repository.ensure_within_root(root, f"{root}/bad\x00name.py")

    # Foreign Windows paths must still be rejected when running on POSIX.
    for foreign in (
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "C:/Windows/System32/drivers/etc/hosts",
        "C:relative\\path",
        "\\\\server\\share\\secret.txt",
        "//server/share/secret.txt",
        "\\rooted\\path",
    ):
        with pytest.raises(RepositoryPathError, match="outside the allowed root"):
            repository.ensure_within_root(root, foreign)


def test_resolve_repository_path_rejects_traversal_absolute_and_git_internals(
    repo_root: Path,
) -> None:
    checkout = repo_root / "checkout"
    checkout.mkdir()
    (checkout / ".git").mkdir()
    (checkout / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (checkout / "app.py").write_text("print('ok')\n", encoding="utf-8")
    outside = repo_root.parent / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("OUTSIDE_SECRET", encoding="utf-8")

    resolved = repository.resolve_repository_path(checkout, "app.py", repository_root=repo_root)
    assert resolved == (checkout / "app.py").resolve()

    with pytest.raises(RepositoryPathError):
        repository.resolve_repository_path(
            checkout, "../outside/secret.txt", repository_root=repo_root
        )
    with pytest.raises(RepositoryPathError):
        repository.resolve_repository_path(checkout, secret, repository_root=repo_root)
    with pytest.raises(RepositoryPathError):
        repository.resolve_repository_path(checkout, ".git/config", repository_root=repo_root)
    with pytest.raises(RepositoryPathError):
        repository.resolve_repository_path(checkout, "app.py\x00", repository_root=repo_root)
    with pytest.raises(RepositoryPathError):
        repository.resolve_repository_path(checkout, "", repository_root=repo_root)
    with pytest.raises(RepositoryPathError):
        repository.resolve_checkout_path(outside, repository_root=repo_root)
    with pytest.raises(RepositoryPathError):
        repository.resolve_repository_path(
            checkout, "C:\\Windows\\System32\\drivers\\etc\\hosts", repository_root=repo_root
        )


def test_symlink_or_junction_escape_is_rejected(repo_root: Path) -> None:
    checkout = repo_root / "checkout"
    checkout.mkdir()
    outside = repo_root.parent / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("OUTSIDE_SECRET_TOKEN", encoding="utf-8")
    link = checkout / "escape"
    try:
        create_dir_link(link, outside)
        with pytest.raises(RepositoryPathError):
            repository.ensure_within_root(repo_root, link)
        with pytest.raises(RepositoryPathError):
            repository.resolve_repository_path(
                checkout, "escape/secret.txt", repository_root=repo_root
            )
        with pytest.raises(RepositoryPathError):
            repository.read_file_snippet(checkout, "escape/secret.txt", repository_root=repo_root)
        assert (
            repository.find_related_files(
                checkout, "OUTSIDE_SECRET_TOKEN", repository_root=repo_root
            )
            == []
        )
        assert repository.get_dependency_manifest(checkout, repository_root=repo_root) == {}
    finally:
        remove_dir_link(link)
        if link.exists():
            remove_dir_link(link)


# ===========================================================================
# Read-only helpers
# ===========================================================================
def test_read_file_snippet_line_ranges_truncation_and_binary(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    snippet = repository.read_file_snippet(
        checkout, "app/charges.py", start_line=1, end_line=4, repository_root=repo_root
    )
    assert snippet.splitlines()[0] == "from decimal import Decimal"
    assert "def charge(amount):" in snippet
    assert len(snippet.splitlines()) <= 4

    assert (
        repository.read_file_snippet(
            checkout, "app/charges.py", start_line=500, repository_root=repo_root
        )
        == ""
    )
    truncated = repository.read_file_snippet(
        checkout, "app/charges.py", max_chars=40, repository_root=repo_root
    )
    assert len(truncated) <= 40
    assert truncated.endswith("...[truncated]")

    (checkout / "data.bin").write_bytes(b"\x00\x01\x02binary")
    assert (
        repository.read_file_snippet(checkout, "data.bin", repository_root=repo_root)
        == "[binary file omitted]"
    )

    with pytest.raises(FileNotFoundError):
        repository.read_file_snippet(checkout, "missing.py", repository_root=repo_root)
    with pytest.raises(ValueError):
        repository.read_file_snippet(checkout, "app/charges.py", start_line=0)
    with pytest.raises(ValueError):
        repository.read_file_snippet(checkout, "app/charges.py", start_line=4, end_line=2)
    with pytest.raises(ValueError):
        repository.read_file_snippet(checkout, "app/charges.py", max_chars=0)


def test_get_dependency_manifest_scrubs_and_bounds(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    manifests = repository.get_dependency_manifest(checkout, repository_root=repo_root)
    assert set(manifests) == {"pyproject.toml", "requirements.txt", "package.json", "go.mod"}
    pyproject = manifests["pyproject.toml"]
    assert "[REDACTED:EMAIL]" in pyproject
    assert "[REDACTED:GITHUB_TOKEN]" in pyproject
    assert EMAIL not in pyproject
    assert GITHUB_TOKEN not in pyproject
    assert "httpx>=0.27" in pyproject
    package = manifests["package.json"]
    assert "[REDACTED:AWS_ACCESS_KEY]" in package
    assert AWS_KEY not in package
    assert "express" in package

    bounded = repository.get_dependency_manifest(checkout, max_chars=45, repository_root=repo_root)
    assert all(len(content) <= 45 for content in bounded.values())
    with pytest.raises(ValueError):
        repository.get_dependency_manifest(checkout, max_chars=0)


def test_find_related_files_ranks_and_ignores_blank_queries(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    ranked = repository.find_related_files(
        checkout, "charge amount validation", repository_root=repo_root
    )
    assert ranked
    assert ranked[0] == "app/charges.py"
    assert "tests/test_charges.py" in ranked
    assert repository.find_related_files(checkout, "the and with") == []
    assert repository.find_related_files(checkout, "") == []
    with pytest.raises(ValueError):
        repository.find_related_files(checkout, "charge", max_results=0)
    with pytest.raises(ValueError):
        repository.find_related_files(checkout, "charge", max_files_scanned=0)
    with pytest.raises(ValueError):
        repository.find_related_files(checkout, "charge", max_file_bytes=0)


def test_find_symbol_definitions_locates_real_module_and_attaches_evidence(
    repo_root: Path,
) -> None:
    checkout = repo_root / "symbols-checkout"
    (checkout / "pkg").mkdir(parents=True)
    real = checkout / "pkg" / "engine.py"
    real.write_text(
        "class Bar:\n    pass\n\n\ndef foo(value):\n    return value + 1\n",
        encoding="utf-8",
    )
    noise_files = {
        checkout / "tests" / "test_engine.py": "def foo(value):\n    pass\n",
        checkout / "docs" / "guide.py": "class Bar:\n    pass\n",
        checkout / ".hidden" / "private.py": "def foo(value):\n    pass\n",
    }
    for path, content in noise_files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    outside = repo_root / "outside-symbols"
    outside.mkdir()
    (outside / "leak.py").write_text("def foo(value):\n    pass\n", encoding="utf-8")
    link = checkout / "linked"
    try:
        create_dir_link(link, outside)
        found = repository.find_symbol_definitions(
            checkout,
            "AssertionError in foo and Bar when calling foo(1)",
            title="foo and Bar misbehave",
            repository_root=repo_root,
        )
        by_symbol = {item.symbol: item for item in found}
        assert by_symbol["foo"].kind == "def"
        assert by_symbol["foo"].file == "pkg/engine.py"
        assert by_symbol["foo"].line == 5
        assert by_symbol["foo"].location == "pkg/engine.py:5"
        assert "def foo(value):" in by_symbol["foo"].snippet
        assert by_symbol["Bar"].kind == "class"
        assert by_symbol["Bar"].file == "pkg/engine.py"
        assert by_symbol["Bar"].line == 1
        assert all(
            not item.file.startswith(("tests/", "docs/", ".hidden/", "linked/")) for item in found
        )

        bundle = stage_ingest.build_evidence_bundle(
            title="foo and Bar crash",
            logs=(
                ">>> from pkg.engine import foo\n"
                ">>> foo(1)\n"
                "AssertionError: Bar returned the wrong value\n"
            ),
            checkout=checkout,
            repository_root=repo_root,
        )
        assert any(
            item.symbol == "foo"
            and item.kind == "def"
            and item.file == "pkg/engine.py"
            and item.line == 5
            for item in bundle.symbol_definitions
        )
        assert any(
            item.symbol == "Bar"
            and item.kind == "class"
            and item.file == "pkg/engine.py"
            and item.line == 1
            for item in bundle.symbol_definitions
        )
        assert bundle.related_files[0] == "pkg/engine.py"
        compact = bundle.compact_json()
        rendered = bundle.render_text()
        assert "pkg/engine.py:5" in compact
        assert "pkg/engine.py:5" in rendered
        assert '"symbol_definitions":[' in compact
        assert all(
            not item.file.startswith(("tests/", "docs/", ".hidden/", "linked/"))
            for item in bundle.symbol_definitions
        )
        serialized = compact
        assert "OUTSIDE" not in serialized
    finally:
        remove_dir_link(link)
        if link.exists():
            remove_dir_link(link)

    with pytest.raises(ValueError):
        repository.find_symbol_definitions(checkout, "foo", max_results=0)
    with pytest.raises(ValueError):
        repository.find_symbol_definitions(checkout, "foo", max_results=True)  # type: ignore[arg-type]
    assert repository.find_symbol_definitions(checkout, "the and with") == []


def test_find_symbol_definitions_returns_bounded_wider_function_window(
    repo_root: Path,
) -> None:
    checkout = repo_root / "wide-symbols-checkout"
    (checkout / "pkg").mkdir(parents=True)
    body_lines = ["def long_runner(value):"]
    body_lines.extend(f"    step_{step} = value + {step}" for step in range(180))
    body_lines.append("    return value")
    (checkout / "pkg" / "longmod.py").write_text("\n".join(body_lines) + "\n", encoding="utf-8")

    found = repository.find_symbol_definitions(
        checkout,
        "AssertionError in long_runner",
        title="long_runner returns wrong value",
        repository_root=repo_root,
    )
    match = next(item for item in found if item.symbol == "long_runner")
    snippet = match.snippet
    assert snippet.startswith("def long_runner(value):")
    assert "step_90 = value + 90" in snippet
    assert "step_179" not in snippet
    assert len(snippet.splitlines()) <= repository.SYMBOL_SNIPPET_MAX_LINES
    assert len(snippet) <= repository.SYMBOL_SNIPPET_MAX_CHARS
    assert len(snippet) > 240

    bundle = stage_ingest.build_evidence_bundle(
        title="long_runner returns wrong value",
        logs=(
            "FAILED tests/test_long.py::test_long - AssertionError\n"
            "ValueError: long_runner produced an unexpected result\n"
        ),
        checkout=checkout,
        repository_root=repo_root,
    )
    evidence = next(item for item in bundle.symbol_definitions if item.symbol == "long_runner")
    assert len(evidence.snippet) > 240
    assert "step_90 = value + 90" in evidence.snippet
    assert len(evidence.snippet) <= repository.SYMBOL_SNIPPET_MAX_CHARS
    assert "step_90 = value + 90" in bundle.compact_json()
    assert "step_90 = value + 90" in bundle.render_text()


def test_symbol_definition_snippet_is_capped_by_chars_safely(repo_root: Path) -> None:
    checkout = repo_root / "huge-symbols-checkout"
    (checkout / "pkg").mkdir(parents=True)
    body_lines = ["def huge_runner(value):"]
    body_lines.extend(f"    value += 1  # {'x' * 200}" for _ in range(120))
    body_lines.append("    return value")
    (checkout / "pkg" / "huge.py").write_text("\n".join(body_lines) + "\n", encoding="utf-8")

    found = repository.find_symbol_definitions(
        checkout,
        "AssertionError in huge_runner",
        title="huge_runner fails",
        repository_root=repo_root,
    )
    match = next(item for item in found if item.symbol == "huge_runner")
    assert match.snippet.startswith("def huge_runner(value):")
    assert len(match.snippet) <= repository.SYMBOL_SNIPPET_MAX_CHARS
    assert len(match.snippet.splitlines()) <= repository.SYMBOL_SNIPPET_MAX_LINES
    assert "...[truncated]" in match.snippet


def test_get_recent_commits_metadata_scrubbing_and_path_filters(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    commits = repository.get_recent_commits(checkout, limit=10, repository_root=repo_root)
    assert [commit.sha for commit in commits] == [
        git_checkout["c4"],
        git_checkout["c3"],
        git_checkout["c2"],
        git_checkout["c1"],
    ]
    assert commits[0].short_sha == git_checkout["c4"][: len(commits[0].short_sha)]
    assert commits[0].subject == "chore: rotate [REDACTED:AWS_ACCESS_KEY] for [REDACTED:EMAIL]"
    assert AWS_KEY not in commits[0].subject
    assert "bob@example.org" not in commits[0].subject
    assert "app/charges.py" in commits[0].files
    assert all("@" not in commit.author for commit in commits)

    touching = repository.get_recent_commits(
        checkout, limit=10, paths=["app/charges.py"], repository_root=repo_root
    )
    assert [commit.sha for commit in touching] == [
        git_checkout["c4"],
        git_checkout["c2"],
        git_checkout["c1"],
    ]
    assert all("app/charges.py" in commit.files for commit in touching)

    limited = repository.get_recent_commits(checkout, limit=1, repository_root=repo_root)
    assert len(limited) == 1 and limited[0].sha == git_checkout["c4"]
    with pytest.raises(ValueError):
        repository.get_recent_commits(checkout, limit=0)
    with pytest.raises(ValueError):
        repository.get_recent_commits(checkout, limit=True)


def test_get_diff_ranges_truncation_paths_and_ref_validation(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    c1, c2 = git_checkout["c1"], git_checkout["c2"]

    diff = repository.get_diff(checkout, base_ref=c1, head_ref=c2, repository_root=repo_root)
    assert "-    return int(amount)" in diff
    assert '+        raise ValueError("missing amount")' in diff
    assert "Decimal(amount)" in diff

    short = repository.get_diff(
        checkout, base_ref=c1, head_ref=c2, max_chars=60, repository_root=repo_root
    )
    assert len(short) <= 60
    assert short.endswith("...[truncated]")

    only_readme = repository.get_diff(
        checkout,
        base_ref=c1,
        head_ref=c2,
        paths=["README.md"],
        repository_root=repo_root,
    )
    assert only_readme == ""

    commit_patch = repository.get_diff(checkout, head_ref=c2, repository_root=repo_root)
    assert '+        raise ValueError("missing amount")' in commit_patch
    head_patch = repository.get_diff(checkout, repository_root=repo_root)
    assert "# rotation note" in head_patch

    with pytest.raises(InvalidGitRefError):
        repository.get_diff(checkout, base_ref="--output=pwn", repository_root=repo_root)
    with pytest.raises(InvalidGitRefError):
        repository.get_diff(checkout, base_ref="HEAD..HEAD", repository_root=repo_root)
    with pytest.raises(InvalidGitRefError):
        repository.get_diff(checkout, base_ref="HEAD main", repository_root=repo_root)
    with pytest.raises(InvalidGitRefError):
        repository.validate_git_ref("@{0}")
    with pytest.raises(ValueError):
        repository.get_diff(checkout, max_chars=0)


def test_git_commands_use_scoped_safe_directory_and_read_only_env(
    monkeypatch: pytest.MonkeyPatch, repo_root: Path
) -> None:
    checkout = repo_root / "checkout"
    checkout.mkdir()
    captured: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(repository.subprocess, "run", fake_run)
    assert repository.get_recent_commits(checkout, limit=3, repository_root=repo_root) == []
    assert len(captured) == 1
    argv, kwargs = captured[0]
    safe_dir = checkout.resolve().as_posix()
    assert argv[:7] == [
        "git",
        "-c",
        f"safe.directory={safe_dir}",
        "-c",
        "credential.helper=",
        "-c",
        "core.quotepath=false",
    ]
    assert argv[7] == "log"
    assert "--global" not in argv
    env = kwargs["env"]
    assert env["GIT_OPTIONAL_LOCKS"] == "0"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"
    assert kwargs["cwd"] == str(checkout.resolve())
    assert kwargs["timeout"] == repository.DEFAULT_GIT_TIMEOUT_SECONDS
    assert kwargs["check"] is False


def test_git_helpers_do_not_modify_global_git_config(
    monkeypatch: pytest.MonkeyPatch,
    repo_root: Path,
    git_checkout: dict[str, Any],
    tmp_path: Path,
) -> None:
    checkout: Path = git_checkout["checkout"]
    global_config = tmp_path / "global.gitconfig"
    global_config.write_text("# untouched global config\n", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_config))

    commits = repository.get_recent_commits(checkout, limit=5, repository_root=repo_root)
    diff = repository.get_diff(
        checkout,
        base_ref=git_checkout["c1"],
        head_ref=git_checkout["c2"],
        repository_root=repo_root,
    )
    assert commits and diff
    assert global_config.read_text(encoding="utf-8") == "# untouched global config\n"


# ===========================================================================
# Worker-only shallow clones and cleanup
# ===========================================================================
@pytest.fixture
def small_git_repo(tmp_path: Path) -> Path:
    src = tmp_path / "small-src"
    init_git_repo(src)
    (src / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    commit_all(src, "initial commit")
    return src


@pytest.fixture
def deep_git_repo(tmp_path: Path) -> Path:
    src = tmp_path / "deep-src"
    init_git_repo(src)
    (src / "counter.txt").write_text("0\n", encoding="utf-8")
    run_git(src, "add", "counter.txt")
    run_git(src, "commit", "-m", "commit 0")
    for index in range(1, 23):
        run_git(src, "commit", "--allow-empty", "-m", f"commit {index}")
    return src


async def test_shallow_clone_uses_depth_20_and_cleans_up(
    tmp_path: Path, deep_git_repo: Path
) -> None:
    base = tmp_path / "clones"
    async with repository.shallow_clone(
        deep_git_repo.as_uri(), ref="main", base_tmp_dir=base
    ) as clone:
        clone_path = clone
        assert clone_path.name.startswith("sentinelos-")
        assert clone_path.is_dir()
        assert clone_path.is_relative_to(base.resolve())
        assert run_git(clone_path, "rev-parse", "--is-shallow-repository").strip() == "true"
        assert run_git(clone_path, "rev-list", "--count", "HEAD").strip() == "20"
        assert (clone_path / ".git" / "shallow").exists()
        assert (clone_path / "counter.txt").exists()
    assert not clone_path.exists()
    assert list(base.iterdir()) == []


async def test_shallow_clone_cleans_up_when_body_raises(
    tmp_path: Path, small_git_repo: Path
) -> None:
    base = tmp_path / "clones"
    captured: list[Path] = []
    with pytest.raises(RuntimeError, match="boom"):
        async with repository.shallow_clone(small_git_repo.as_uri(), base_tmp_dir=base) as clone:
            captured.append(clone)
            assert clone.exists()
            raise RuntimeError("boom")
    assert len(captured) == 1
    assert not captured[0].exists()
    assert list(base.iterdir()) == []


async def test_shallow_clone_cleans_up_after_git_failure(tmp_path: Path) -> None:
    base = tmp_path / "clones"
    missing = tmp_path / "does-not-exist"
    with pytest.raises(ShallowCloneError) as excinfo:
        async with repository.shallow_clone(str(missing), base_tmp_dir=base):
            pytest.fail("clone failure must not enter the context body")
    assert excinfo.value.returncode not in (None, 0)
    assert base.exists()
    assert list(base.iterdir()) == []


async def test_shallow_clone_redacts_token_and_cleans_up_on_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    base = tmp_path / "clones"
    encoded = quote(FAKE_CLONE_TOKEN, safe="")
    captured_args: list[str] = []
    captured_dir: list[Path] = []

    def failing_run(args: Any, **kwargs: Any) -> Any:
        del kwargs
        captured_args.extend(str(item) for item in args)
        clone_dir = Path(str(args[-1]))
        captured_dir.append(clone_dir)
        raise GitCommandError(
            "git " + " ".join(str(item) for item in args),
            128,
            stdout=f"stdout token={FAKE_CLONE_TOKEN} encoded={encoded}",
            stderr=(
                f"fatal: unable to access 'https://x-access-token:{encoded}@github.com/"
                f"acme/private.git': {FAKE_CLONE_TOKEN}"
            ),
        )

    monkeypatch.setattr(repository, "_run_git", failing_run)
    with pytest.raises(ShallowCloneError) as excinfo:
        async with repository.shallow_clone(
            "https://github.com/acme/private.git",
            token=FAKE_CLONE_TOKEN,
            base_tmp_dir=base,
        ):
            pytest.fail("clone failure must not enter the context body")
    error = excinfo.value
    assert FAKE_CLONE_TOKEN not in str(error)
    assert encoded not in str(error)
    for text in (error.repo_url, error.stdout, error.stderr):
        assert FAKE_CLONE_TOKEN not in text
        assert encoded not in text
    assert "[REDACTED" in error.stderr
    clone_url = next(item for item in captured_args if item.startswith("https://x-access-token:"))
    assert clone_url == f"https://x-access-token:{encoded}@github.com/acme/private.git"
    assert "--depth=20" in captured_args
    assert "--filter=blob:none" in captured_args
    assert len(captured_dir) == 1
    assert not captured_dir[0].exists()
    assert list(base.iterdir()) == []


async def test_shallow_clone_validates_inputs(tmp_path: Path) -> None:
    base = tmp_path / "clones"
    with pytest.raises(RepositoryError):
        async with repository.shallow_clone("", base_tmp_dir=base):
            pass
    with pytest.raises(RepositoryError):
        async with repository.shallow_clone("https://example.com/repo with space.git"):
            pass
    with pytest.raises(RepositoryError):
        async with repository.shallow_clone("--upload-pack=evil"):
            pass
    with pytest.raises(InvalidGitRefError):
        async with repository.shallow_clone(
            "https://example.com/acme/repo.git",
            ref="--upload-pack=evil",
            base_tmp_dir=base,
        ):
            pass
    with pytest.raises(ValueError):
        async with repository.shallow_clone(
            "https://example.com/acme/repo.git",
            base_tmp_dir=base,
            timeout_seconds=0,
        ):
            pass
    assert not base.exists()


# ===========================================================================
# Repository memory: scrubbing, similarity, repo scoping, pgvector SQL
# ===========================================================================
async def create_org_and_repo(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    full_name: str = "acme/demo",
) -> tuple[Organization, Repository]:
    async with session_factory() as session:
        org = Organization(name="Acme Robotics")
        session.add(org)
        await session.flush()
        repo = Repository(org_id=org.id, full_name=full_name)
        session.add(repo)
        await session.commit()
        await session.refresh(org)
        await session.refresh(repo)
        return org, repo


async def persist_memory(
    session_factory: async_sessionmaker[AsyncSession], **kwargs: Any
) -> RepoMemory:
    async with session_factory() as session:
        row = await memory.store_memory(session, **kwargs)
        await session.commit()
        await session.refresh(row)
        return row


async def fetch_matches(
    session_factory: async_sessionmaker[AsyncSession], **kwargs: Any
) -> list[memory.MemoryMatch]:
    async with session_factory() as session:
        return await memory.query_similar_memories(session, **kwargs)


async def test_store_memory_scrubs_and_validates(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _org, repo = await create_org_and_repo(session_factory)
    stored = await persist_memory(
        session_factory,
        repo_id=repo.id,
        error_signature=f"ValueError in charges for {EMAIL} with {GITHUB_TOKEN}",
        root_cause_summary=f"Missing guard; key {AWS_KEY} reached db for {EMAIL}",
        patch_summary=f"Validate amount; Bearer {BEARER_VALUE} rotated",
        outcome=MemoryOutcome.REJECTED,
        feedback_reason=f'Approver {EMAIL} rejected due to password = "hunter2"',
    )
    assert stored.repo_id == repo.id
    assert (
        stored.error_signature
        == "ValueError in charges for [REDACTED:EMAIL] with [REDACTED:GITHUB_TOKEN]"
    )
    assert EMAIL not in stored.root_cause_summary
    assert AWS_KEY not in stored.root_cause_summary
    assert "[REDACTED:AWS_ACCESS_KEY]" in stored.root_cause_summary
    assert "[REDACTED:EMAIL]" in stored.root_cause_summary
    assert BEARER_VALUE not in (stored.patch_summary or "")
    assert "[REDACTED:BEARER_TOKEN]" in (stored.patch_summary or "")
    assert "hunter2" not in (stored.feedback_reason or "")
    assert stored.outcome == MemoryOutcome.REJECTED.value
    assert stored.embedding is not None
    assert len(stored.embedding) == memory.EMBEDDING_DIMENSIONS
    norm = sum(value * value for value in stored.embedding) ** 0.5
    assert norm == pytest.approx(1.0, abs=1e-9)

    with pytest.raises(ValueError):
        await _store_with_session_error(
            session_factory,
            repo_id=repo.id,
            error_signature="   ",
            root_cause_summary="valid",
        )
    with pytest.raises(ValueError):
        await _store_with_session_error(
            session_factory,
            repo_id=repo.id,
            error_signature="valid",
            root_cause_summary="   ",
        )
    with pytest.raises(ValueError):
        await _store_with_session_error(
            session_factory,
            repo_id=None,
            error_signature="valid",
            root_cause_summary="valid",
        )
    with pytest.raises(ValueError):
        await _store_with_session_error(
            session_factory,
            repo_id=repo.id,
            error_signature="valid",
            root_cause_summary="valid",
            outcome="not-an-outcome",
        )
    with pytest.raises(ValueError):
        await _store_with_session_error(
            session_factory,
            repo_id=repo.id,
            error_signature="valid",
            root_cause_summary="valid",
            embedding=[float("nan"), 1.0],
        )
    with pytest.raises(ValueError):
        await _store_with_session_error(
            session_factory,
            repo_id=repo.id,
            error_signature="valid",
            root_cause_summary="valid",
            embedding=[],
        )
    async with session_factory() as session:
        rows = list((await session.execute(select(RepoMemory))).scalars().all())
        assert len(rows) == 1


async def _store_with_session_error(
    session_factory: async_sessionmaker[AsyncSession], **kwargs: Any
) -> RepoMemory:
    async with session_factory() as session:
        return await memory.store_memory(session, **kwargs)


async def test_query_memory_similarity_ranking_and_repo_scoping(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _org, repo_one = await create_org_and_repo(session_factory, full_name="acme/one")
    _org2, repo_two = await create_org_and_repo(session_factory, full_name="acme/two")
    exact_signature = "ZeroDivisionError: division by zero in app/charges.py"
    related_signature = "ZeroDivisionError division by zero charges handler"
    unrelated_signature = "ModuleNotFoundError: No module named flask"

    exact = await persist_memory(
        session_factory,
        repo_id=repo_one.id,
        error_signature=exact_signature,
        root_cause_summary="Exact known cause",
        outcome=MemoryOutcome.MERGED,
    )
    related = await persist_memory(
        session_factory,
        repo_id=repo_one.id,
        error_signature=related_signature,
        root_cause_summary="Related charges cause",
        outcome=MemoryOutcome.REJECTED,
    )
    unrelated = await persist_memory(
        session_factory,
        repo_id=repo_one.id,
        error_signature=unrelated_signature,
        root_cause_summary="Dependency missing",
        outcome=MemoryOutcome.CLOSED,
    )
    other_repo = await persist_memory(
        session_factory,
        repo_id=repo_two.id,
        error_signature=exact_signature,
        root_cause_summary="Other repo exact cause",
        outcome=MemoryOutcome.MERGED,
    )
    async with session_factory() as session:
        null_repo = RepoMemory(
            repo_id=None,
            error_signature=exact_signature,
            root_cause_summary="Unscoped row must never be returned",
            outcome=MemoryOutcome.MERGED.value,
            embedding=memory.embed_error_signature(exact_signature),
        )
        session.add(null_repo)
        await session.commit()
        await session.refresh(null_repo)

    matches = await fetch_matches(
        session_factory,
        repo_id=repo_one.id,
        error_signature=exact_signature,
        limit=10,
        min_similarity=0.0,
    )
    assert [match.memory.id for match in matches] == [
        exact.id,
        related.id,
        unrelated.id,
    ]
    assert matches[0].similarity == pytest.approx(1.0, abs=1e-6)
    assert matches[0].cosine_similarity == pytest.approx(1.0, abs=1e-6)
    assert matches[0].token_similarity == pytest.approx(1.0, abs=1e-6)
    assert matches[1].similarity > matches[2].similarity
    assert matches[1].similarity > 0.3
    assert matches[2].token_similarity == pytest.approx(0.0, abs=1e-6)
    assert matches[2].similarity < 0.2
    returned_ids = {match.memory.id for match in matches}
    assert other_repo.id not in returned_ids
    assert null_repo.id not in returned_ids
    assert all(match.memory.repo_id == repo_one.id for match in matches)

    strict = await fetch_matches(
        session_factory,
        repo_id=repo_one.id,
        error_signature=exact_signature,
        limit=10,
        min_similarity=0.9,
    )
    assert [match.memory.id for match in strict] == [exact.id]

    top_one = await fetch_matches(
        session_factory,
        repo_id=repo_one.id,
        error_signature=exact_signature,
        limit=1,
    )
    assert [match.memory.id for match in top_one] == [exact.id]

    other_matches = await fetch_matches(
        session_factory,
        repo_id=repo_two.id,
        error_signature=exact_signature,
        limit=10,
    )
    assert [match.memory.id for match in other_matches] == [other_repo.id]

    with pytest.raises(ValueError):
        await fetch_matches(session_factory, repo_id=repo_one.id, error_signature="   ")
    with pytest.raises(ValueError):
        await fetch_matches(session_factory, repo_id=None, error_signature="x")
    with pytest.raises(ValueError):
        await fetch_matches(session_factory, repo_id=repo_one.id, error_signature="x", limit=0)
    with pytest.raises(ValueError):
        await fetch_matches(
            session_factory,
            repo_id=repo_one.id,
            error_signature="x",
            min_similarity=1.5,
        )


async def test_query_memory_uses_embedding_cosine_component(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _org, repo = await create_org_and_repo(session_factory)
    query_signature = "Database connection refused during checkout"
    query_embedding = memory.embed_error_signature(query_signature)
    stored = await persist_memory(
        session_factory,
        repo_id=repo.id,
        error_signature="something completely unrelated xyzzy",
        root_cause_summary="Semantic-only match",
        outcome=MemoryOutcome.MERGED,
        embedding=query_embedding,
    )
    matches = await fetch_matches(
        session_factory,
        repo_id=repo.id,
        error_signature=query_signature,
        limit=5,
        min_similarity=0.0,
    )
    assert len(matches) == 1
    match = matches[0]
    assert match.memory.id == stored.id
    assert match.token_similarity == pytest.approx(0.0, abs=1e-9)
    assert match.cosine_similarity == pytest.approx(1.0, abs=1e-6)
    assert match.similarity == pytest.approx(0.5, abs=1e-6)


def test_pgvector_cosine_statement_compiles_for_postgres() -> None:
    repo_id = uuid4()
    embedding = memory.embed_error_signature("ZeroDivisionError charges")
    statement = memory.build_pgvector_cosine_statement(
        repo_id=repo_id, embedding=embedding, candidate_limit=7
    )
    compiled = statement.compile(dialect=postgresql.dialect())
    sql = str(compiled)
    assert "<=>" in sql
    assert "repo_memory.repo_id" in sql
    assert "repo_memory.embedding IS NOT NULL" in sql
    assert "ORDER BY distance" in sql
    assert "LIMIT" in sql
    assert "query_embedding" in compiled.params
    assert "repo_id_1" in compiled.params
    assert compiled.params["query_embedding"] == embedding
    assert compiled.params["repo_id_1"] == repo_id
    with pytest.raises(ValueError):
        memory.build_pgvector_cosine_statement(repo_id=repo_id, embedding=[], candidate_limit=5)
    with pytest.raises(ValueError):
        memory.build_pgvector_cosine_statement(
            repo_id=repo_id, embedding=embedding, candidate_limit=0
        )
    with pytest.raises(ValueError):
        memory.build_pgvector_cosine_statement(
            repo_id=None,
            embedding=embedding,
            candidate_limit=5,  # type: ignore[arg-type]
        )


# ===========================================================================
# Pure evidence extraction helpers
# ===========================================================================
def test_extract_stack_frames_parses_python_node_and_go_with_limits() -> None:
    traceback = (
        "Traceback (most recent call last):\n"
        '  File "/ci/work/app/charges.py", line 9, in charge\n'
        "    return Decimal(amount)\n"
        '  File "/ci/work/app/api.py", line 7, in handler\n'
        "    charge(None)\n"
        "ValueError: missing amount\n"
    )
    frames = stage_ingest.extract_stack_frames(traceback)
    assert [(f.file, f.line, f.function) for f in frames] == [
        ("/ci/work/app/charges.py", 9, "charge"),
        ("/ci/work/app/api.py", 7, "handler"),
    ]

    node_log = (
        "TypeError: Cannot read properties of undefined (reading 'charge')\n"
        "    at chargeHandler (/ci/work/src/charges.ts:19:11)\n"
        "    at async run (/ci/work/src/index.ts:8:3)\n"
    )
    node_frames = stage_ingest.extract_stack_frames(node_log)
    assert [(f.file, f.line, f.function) for f in node_frames] == [
        ("/ci/work/src/charges.ts", 19, "chargeHandler"),
        ("/ci/work/src/index.ts", 8, "async run"),
    ]

    go_log = (
        "panic: runtime error: invalid memory address or nil pointer dereference\n"
        "main.chargeHandler(0xc000010000)\n"
        "\t/ci/work/app/charges.go:42 +0x1d\n"
        "main.main()\n"
        "\t/ci/work/app/main.go:10 +0x1d\n"
    )
    go_frames = stage_ingest.extract_stack_frames(go_log)
    assert [(f.file, f.line, f.function) for f in go_frames] == [
        ("/ci/work/app/charges.go", 42, "main.chargeHandler"),
        ("/ci/work/app/main.go", 10, "main.main"),
    ]

    many = "\n".join(
        f'  File "/ci/app.py", line {index}, in func_{index}' for index in range(1, 16)
    )
    limited = stage_ingest.extract_stack_frames(many, limit=3)
    assert [frame.line for frame in limited] == [13, 14, 15]
    assert limited[-1].function == "func_15"

    secret_log = f'  File "/ci/{EMAIL}/app.py", line 1, in f\n'
    scrubbed = stage_ingest.extract_stack_frames(secret_log)
    assert EMAIL not in scrubbed[0].file
    assert "[REDACTED:EMAIL]" in scrubbed[0].file
    with pytest.raises(ValueError):
        stage_ingest.extract_stack_frames(traceback, limit=0)


def test_extract_stack_frames_normalizes_checkout_paths(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    log = (
        "Traceback (most recent call last):\n"
        '  File "/home/runner/work/demo/demo/app/charges.py", line 5, in charge\n'
        '  File "app/api.py", line 5, in handler\n'
        '  File "/home/runner/work/other/missing.py", line 1, in nope\n'
    )
    frames = stage_ingest.extract_stack_frames(log, checkout=checkout)
    assert [frame.file for frame in frames] == [
        "app/charges.py",
        "app/api.py",
        "/home/runner/work/other/missing.py",
    ]
    assert frames[0].line == 5 and frames[0].function == "charge"


def test_extract_failing_tests_multiple_ecosystems_dedup_and_limit() -> None:
    log = (
        f"FAILED tests/test_charges.py::test_charge_handler - AssertionError for {EMAIL}\n"
        "ERROR tests/test_models.py::test_missing\n"
        "FAILED tests/test_charges.py::test_charge_handler - duplicate\n"
        "FAIL: test_legacy (tests.legacy.LegacyTests)\n"
        "  --- FAIL: TestChargeHandler (0.00s)\n"
        "not ok 3 - widget renders\n"
        "  \u2715 renders empty state (12 ms)\n"
        "ERROR collecting tests/test_broken.py\n"
    )
    tests = stage_ingest.extract_failing_tests(log)
    assert tests == [
        "tests/test_charges.py::test_charge_handler",
        "tests/test_models.py::test_missing",
        "tests.legacy.LegacyTests.test_legacy",
        "TestChargeHandler",
        "widget renders",
        "renders empty state",
    ]
    assert EMAIL not in " ".join(tests)
    limited = stage_ingest.extract_failing_tests(log, limit=2)
    assert limited == tests[:2]
    with pytest.raises(ValueError):
        stage_ingest.extract_failing_tests(log, limit=0)


def test_extract_error_message_picks_last_exception_and_scrubs() -> None:
    log = (
        "Traceback (most recent call last):\n"
        '  File "app.py", line 1, in main\n'
        "KeyError: 'user'\n"
        f"requests.exceptions.ConnectionError: failed for {EMAIL} with token {GITHUB_TOKEN}\n"
    )
    message = stage_ingest.extract_error_message(log)
    assert message.startswith("requests.exceptions.ConnectionError:")
    assert "[REDACTED:EMAIL]" in message
    assert "[REDACTED:GITHUB_TOKEN]" in message
    assert EMAIL not in message and GITHUB_TOKEN not in message
    assert stage_ingest.extract_error_message("plain failure line") == "plain failure line"
    assert stage_ingest.extract_error_message("") == ""
    long_message = stage_ingest.extract_error_message("ValueError: " + "x" * 2000, max_chars=60)
    assert len(long_message) <= 60


def test_extract_payload_text_scrubs_and_ignores_sensitive_keys() -> None:
    payload = {
        "message": f"failed for {EMAIL} with {AWS_KEY}",
        "token": "super-secret-token-value",
        "password": "hunter2-password",
        "nested": {
            "logs": f"Authorization: Bearer {BEARER_VALUE}",
            "ok": "not an interesting key",
        },
        "events": [{"exception": f"ValueError: bad key {OPENAI_KEY}"}],
    }
    text = stage_ingest.extract_payload_text(payload)
    assert "[REDACTED:EMAIL]" in text
    assert "[REDACTED:AWS_ACCESS_KEY]" in text
    assert "[REDACTED:OPENAI_KEY]" in text
    assert "Bearer [REDACTED:BEARER_TOKEN]" in text
    assert "super-secret-token-value" not in text
    assert "hunter2-password" not in text
    assert "not an interesting key" not in text


def test_text_helpers_estimate_and_truncate() -> None:
    assert stage_ingest.estimate_tokens("") == 0
    assert stage_ingest.estimate_tokens("abcd") == 1
    assert stage_ingest.estimate_tokens("abcde") == 2
    assert stage_ingest.truncate_text("short", 10) == "short"
    assert stage_ingest.truncate_text("abcdefghij", 0) == ""
    trimmed = stage_ingest.truncate_text("x" * 100, 25)
    assert len(trimmed) == 25
    assert "truncated" in trimmed
    with pytest.raises(ValueError):
        stage_ingest.truncate_text("x", -1)


# ===========================================================================
# Evidence bundle assembly
# ===========================================================================
def build_rich_logs() -> str:
    return (
        f"FAILED tests/test_charges.py::test_charge_handler - AssertionError for {EMAIL}\n"
        "Traceback (most recent call last):\n"
        '  File "/home/runner/work/demo/demo/app/charges.py", line 9, in charge\n'
        "    return Decimal(amount)\n"
        '  File "/home/runner/work/demo/demo/app/api.py", line 7, in handler\n'
        "    charge(None)\n"
        f"ValueError: missing amount for {EMAIL} using {GITHUB_TOKEN}\n"
        f"debug: Authorization: Bearer {BEARER_VALUE}\n"
    )


def test_build_evidence_bundle_extracts_scrubs_and_repo_evidence(
    repo_root: Path, git_checkout: dict[str, Any]
) -> None:
    checkout: Path = git_checkout["checkout"]
    diff = (
        "--- a/app/charges.py\n+++ b/app/charges.py\n@@ -1,2 +1,4 @@\n"
        f'-password = "hunter2"\n+api_key = "{OPENAI_KEY}"\n'
    )
    raw_payload = {
        "message": "payload message should be harvested",
        "logs": f"payload log for {EMAIL}",
        "token": GITHUB_TOKEN,
        "nested": {"exception": f"ValueError: nested {AWS_KEY}"},
    }
    bundle = stage_ingest.build_evidence_bundle(
        title=f"Charge failure reported by {EMAIL}",
        source="github_actions",
        logs=build_rich_logs(),
        diff=diff,
        raw_payload=raw_payload,
        checkout=checkout,
        repository_root=repo_root,
        token_budget=2400,
    )
    serialized = bundle.compact_json()
    rendered = bundle.render_text()
    for secret in (
        AWS_KEY,
        GITHUB_TOKEN,
        OPENAI_KEY,
        EMAIL,
        BEARER_VALUE,
        "bob@example.org",
        "hunter2",
    ):
        assert secret not in serialized
        assert secret not in rendered
    assert "[REDACTED:EMAIL]" in bundle.title
    assert "[REDACTED:GITHUB_TOKEN]" in bundle.logs_excerpt
    assert "[REDACTED:BEARER_TOKEN]" in bundle.logs_excerpt
    assert bundle.source == "github_actions"
    assert bundle.error_message.startswith("ValueError: missing amount")
    assert "[REDACTED:EMAIL]" in bundle.error_message
    assert [(f.file, f.line, f.function) for f in bundle.stack_frames] == [
        ("app/charges.py", 9, "charge"),
        ("app/api.py", 7, "handler"),
    ]
    assert bundle.failing_tests == ["tests/test_charges.py::test_charge_handler"]
    assert "app/charges.py" in bundle.related_files
    assert set(bundle.dependency_manifests) == {
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "go.mod",
    }
    assert "[REDACTED:EMAIL]" in bundle.dependency_manifests["pyproject.toml"]
    assert "[REDACTED:GITHUB_TOKEN]" in bundle.dependency_manifests["pyproject.toml"]
    assert "[REDACTED:AWS_ACCESS_KEY]" in bundle.dependency_manifests["package.json"]
    assert bundle.diff_excerpt
    assert "[REDACTED:SECRET]" in bundle.diff_excerpt
    assert "[REDACTED:OPENAI_KEY]" in bundle.diff_excerpt
    assert bundle.recent_commits
    commit_shas = [commit.sha for commit in bundle.recent_commits]
    assert git_checkout["c4"] in commit_shas
    assert git_checkout["c2"] in commit_shas
    assert git_checkout["c3"] not in commit_shas
    rotate_commit = next(c for c in bundle.recent_commits if c.sha == git_checkout["c4"])
    assert "[REDACTED:AWS_ACCESS_KEY]" in rotate_commit.subject
    assert "[REDACTED:EMAIL]" in rotate_commit.subject
    assert bundle.truncated is False
    assert bundle.estimated_tokens <= 2400
    assert bundle.estimated_tokens == stage_ingest.estimate_tokens(bundle.compact_json())
    assert stage_ingest.estimate_tokens(serialized) == bundle.estimated_tokens


def test_build_evidence_bundle_accepts_separate_stack_trace_and_payload_only_logs() -> None:
    stack_trace = (
        "Traceback (most recent call last):\n"
        '  File "app/worker.py", line 22, in run\n'
        "    raise RuntimeError('boom')\n"
        "RuntimeError: boom\n"
    )
    bundle = stage_ingest.build_evidence_bundle(
        title="Worker crash",
        source="sentry",
        logs="",
        stack_trace=stack_trace,
        error_message=f"explicit {EMAIL}",
        raw_payload={"logs": f"payload fallback {AWS_KEY}"},
        token_budget=1500,
    )
    assert bundle.stack_frames and bundle.stack_frames[0].file == "app/worker.py"
    assert bundle.error_message == "explicit [REDACTED:EMAIL]"
    assert "RuntimeError: boom" in bundle.logs_excerpt
    assert bundle.recent_commits == []

    payload_only = stage_ingest.build_evidence_bundle(
        title="Payload only",
        logs="",
        stack_trace="",
        raw_payload={"logs": f"payload log {EMAIL}", "message": "boom"},
    )
    assert "[REDACTED:EMAIL]" in payload_only.logs_excerpt
    assert "payload log" in payload_only.logs_excerpt


def test_token_budget_truncates_lower_priority_content_first() -> None:
    logs = (
        "FAILED tests/test_a.py::test_x - boom\n"
        + "noise log line with details\n" * 2000
        + "ValueError: final boom\n"
    )
    bundle = stage_ingest.build_evidence_bundle(
        title="Long logs incident",
        logs=logs,
        diff="+added line\n" * 1000,
        token_budget=160,
    )
    assert bundle.truncated is True
    assert bundle.estimated_tokens <= 160
    assert stage_ingest.estimate_tokens(bundle.compact_json()) == bundle.estimated_tokens
    assert bundle.title == "Long logs incident"
    assert bundle.error_message == "ValueError: final boom"
    assert bundle.failing_tests == ["tests/test_a.py::test_x"]
    assert len(bundle.logs_excerpt) < len(logs)
    assert len(bundle.logs_excerpt) < stage_ingest.DEFAULT_MAX_LOGS_CHARS

    tiny = stage_ingest.build_evidence_bundle(
        title="Tiny budget",
        logs="lots of words " * 5000,
        token_budget=32,
    )
    assert tiny.truncated is True
    assert tiny.estimated_tokens <= 32
    assert stage_ingest.estimate_tokens(tiny.compact_json()) == tiny.estimated_tokens

    with pytest.raises(ValueError):
        stage_ingest.build_evidence_bundle(title="Too small", token_budget=31)
    with pytest.raises(ValueError):
        stage_ingest.build_evidence_bundle(title="Bool budget", token_budget=True)
    with pytest.raises(ValueError):
        stage_ingest.build_evidence_bundle(title="Bad limit", max_commits=0)


def test_build_evidence_bundle_degrades_without_git_history(repo_root: Path) -> None:
    checkout = repo_root / "checkout"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text('[project]\nname = "nogit"\n', encoding="utf-8")
    bundle = stage_ingest.build_evidence_bundle(
        title="No git history",
        logs="ValueError: boom",
        checkout=checkout,
        repository_root=repo_root,
    )
    assert bundle.recent_commits == []
    assert "pyproject.toml" in bundle.dependency_manifests
    assert bundle.error_message == "ValueError: boom"


def test_build_evidence_bundle_blocks_checkout_outside_root_and_symlink_leaks(
    repo_root: Path,
) -> None:
    outside = repo_root.parent / "outside"
    outside.mkdir()
    (outside / "leak.py").write_text("OUTSIDE_SECRET_TOKEN = 'charge handler'\n", encoding="utf-8")
    with pytest.raises(RepositoryPathError):
        stage_ingest.build_evidence_bundle(title="Escape", checkout=outside)

    checkout = repo_root / "checkout"
    checkout.mkdir()
    link = checkout / "escape"
    try:
        create_dir_link(link, outside)
        logs = (
            "FAILED tests/test_x.py::test_leak\n"
            "Traceback (most recent call last):\n"
            '  File "escape/leak.py", line 3, in leak\n'
            "ValueError: charge handler\n"
        )
        bundle = stage_ingest.build_evidence_bundle(
            title="Symlink leak check",
            logs=logs,
            checkout=checkout,
            repository_root=repo_root,
        )
        serialized = bundle.compact_json()
        assert "OUTSIDE_SECRET_TOKEN" not in serialized
        assert all(not path.startswith("escape/") for path in bundle.related_files)
        assert bundle.recent_commits == []
    finally:
        remove_dir_link(link)
        if link.exists():
            remove_dir_link(link)


def test_stage_ingest_is_pure_code_without_litellm_import() -> None:
    tree = ast.parse(inspect.getsource(stage_ingest))
    imported_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.append(node.module)
    forbidden = ("litellm", "llm_router", "openai", "anthropic", "httpx")
    assert not [
        module for module in imported_modules if any(name in module.lower() for name in forbidden)
    ]

    backend_dir = Path(__file__).resolve().parents[1]
    completed = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            (
                "import sys; import app.pipeline.stage_ingest; "
                "assert 'litellm' not in sys.modules; "
                "assert 'app.services.llm_router' not in sys.modules"
            ),
        ],
        cwd=str(backend_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
