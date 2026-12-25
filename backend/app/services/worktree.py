"""Isolated approval-gated Git worktree engine.

Safety properties enforced by this module:

* A temporary linked worktree is created on a fresh branch
  ``sentinelos/fix-<short_id>`` from the requested base ref. The source checkout's
  working tree and checked-out branch are never modified, and protected branches
  (``main`` / ``master``) are never checked out, committed to, or pushed.
* Every Git invocation is scoped with ``-c safe.directory=<exact_path>`` for the
  invocation only and disables credential prompts/helpers; global Git config is
  never touched.
* ``git apply --check`` runs **before** the approved unified diff is applied, so a
  malformed or stale patch never leaves a half-applied change.
* After applying the exact diff and writing the exact regression test, changed
  paths are verified against the approved ``target_files`` plus the regression
  test path. Any unexpected/missing change aborts before commit or push.
* The temporary worktree is unconditionally removed in ``finally`` (via
  ``git worktree remove --force`` plus a direct directory-removal fallback).
* Pushes are plain, explicit, non-force pushes to ``refs/heads/<branch>``; force
  flags are never constructed.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import re
import subprocess
import tempfile
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from app.security import scrub_text
from app.services.repository import (
    _git_env,
    _normalize_relative_path,
    _remove_tree,
    _sanitize_git_text,
    validate_git_ref,
)

WORKTREE_BRANCH_PREFIX = "sentinelos/fix-"
PROTECTED_BRANCHES: frozenset[str] = frozenset({"main", "master"})
WORKTREE_GIT_TIMEOUT_SECONDS = 60.0
WORKTREE_CLEANUP_TIMEOUT_SECONDS = 20.0
WORKTREE_PUSH_TIMEOUT_SECONDS = 120.0
MAX_GIT_ERROR_CHARS = 1200
MAX_COMMIT_MESSAGE_CHARS = 2000
_SHORT_ID_RE = re.compile(r"[^A-Za-z0-9_-]+")
_REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$")


class WorktreeError(RuntimeError):
    """Base class for isolated worktree failures (messages are scrubbed)."""


class WorktreePathError(WorktreeError, ValueError):
    """A path/branch argument violated the worktree path policy."""


class WorktreeApplyError(WorktreeError):
    """The approved diff or regression test could not be applied exactly."""


class WorktreeVerificationError(WorktreeError):
    """The worktree changed files did not match the approved change set."""


class WorktreePushError(WorktreeError):
    """Pushing the temporary fix branch failed."""


def _run_git_sync(
    args: Sequence[str],
    *,
    cwd: Path,
    safe_dirs: Sequence[Path],
    timeout: float = WORKTREE_GIT_TIMEOUT_SECONDS,
    secrets: Sequence[str] = (),
    error_cls: type[WorktreeError] = WorktreeError,
    extra_env: Mapping[str, str] | None = None,
) -> str:
    """Run one scoped Git command and return stdout, scrubbed on failure."""

    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    argv: list[str] = ["git"]
    for safe_dir in safe_dirs:
        argv.extend(["-c", f"safe.directory={safe_dir.as_posix()}"])
    argv.extend(["-c", "credential.helper=", "-c", "core.quotepath=false", *args])
    display = _sanitize_git_text(" ".join(str(part) for part in args), secrets)
    env = _git_env()
    if extra_env:
        env.update(extra_env)
    try:
        completed = subprocess.run(  # noqa: S603
            argv,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise error_cls(f"git command timed out after {timeout:.0f}s: {display[:300]}") from exc
    except OSError as exc:
        raise error_cls(
            f"git could not be started ({type(exc).__name__}): {display[:300]}"
        ) from exc

    stdout = completed.stdout.decode("utf-8", errors="replace") if completed.stdout else ""
    stderr = completed.stderr.decode("utf-8", errors="replace") if completed.stderr else ""
    if completed.returncode != 0:
        detail = _sanitize_git_text(stderr.strip() or stdout.strip(), secrets)
        message = f"git command failed (exit {completed.returncode}): {display[:300]}"
        if detail:
            message += f": {detail[:MAX_GIT_ERROR_CHARS]}"
        raise error_cls(_sanitize_git_text(message, secrets))
    return stdout


def _sanitize_remote_display(remote: str, secrets: Sequence[str]) -> str:
    try:
        parsed = urlsplit(remote)
    except ValueError:
        return _sanitize_git_text(remote, secrets)
    if parsed.scheme and "@" in parsed.netloc:
        host = parsed.netloc.rsplit("@", 1)[1]
        remote = f"{parsed.scheme}://{host}{parsed.path}"
    return _sanitize_git_text(remote, secrets)


def _normalize_short_id(short_id: str) -> str:
    if not isinstance(short_id, str):
        raise WorktreePathError("short_id must be a string")
    cleaned = _SHORT_ID_RE.sub("-", short_id.strip()).strip("-_")
    cleaned = cleaned[:48]
    if not cleaned:
        raise WorktreePathError("short_id must contain at least one safe character")
    return cleaned


def validate_fix_branch(branch_name: str) -> str:
    """Validate a temporary fix branch name (never a protected branch)."""

    if not isinstance(branch_name, str):
        raise WorktreePathError("branch_name must be a string")
    branch = branch_name.strip()
    if not branch.startswith(WORKTREE_BRANCH_PREFIX):
        raise WorktreePathError(f"branch_name must start with {WORKTREE_BRANCH_PREFIX!r}")
    if branch in PROTECTED_BRANCHES or branch.lower() in PROTECTED_BRANCHES:
        raise WorktreePathError("protected branches may never be used as the fix branch")
    if len(branch) > 200:
        raise WorktreePathError("branch_name is too long")
    if branch.startswith("-") or ".." in branch or "@{" in branch:
        raise WorktreePathError("branch_name contains forbidden revision syntax")
    forbidden = set("\\:?*[ \t\r\n\x00\x7f")
    if any(ch in forbidden or ord(ch) < 32 for ch in branch):
        raise WorktreePathError("branch_name contains forbidden characters")
    return branch


def _write_bytes(path: Path, content: bytes) -> None:
    path.write_bytes(content)


def _write_regression_test(root: Path, relative_path: str, code: str) -> str:
    """Write the exact approved test bytes inside the worktree, symlink-safe."""

    normalized = _normalize_relative_path(relative_path)
    root_resolved = root.resolve()
    target = root_resolved.joinpath(*normalized.split("/"))
    try:
        resolved_parent = target.parent.resolve()
    except OSError as exc:
        raise WorktreePathError("regression test parent could not be resolved") from exc
    resolved = resolved_parent / target.name
    if not resolved.is_relative_to(root_resolved) or resolved == root_resolved:
        raise WorktreePathError("regression test path resolves outside the worktree")
    if resolved.is_symlink():
        raise WorktreePathError("regression test path must not be a symlink")
    if resolved.exists() and resolved.is_dir():
        raise WorktreePathError("regression test path is a directory")
    resolved_parent.mkdir(parents=True, exist_ok=True)
    resolved.write_bytes(code.encode("utf-8"))
    return normalized


def _read_regression_test_bytes(root: Path, relative_path: str) -> bytes | None:
    """Read the on-disk regression test bytes through the same safe path policy."""

    normalized = _normalize_relative_path(relative_path)
    root_resolved = root.resolve()
    target = root_resolved.joinpath(*normalized.split("/"))
    try:
        resolved_parent = target.parent.resolve()
    except OSError:
        return None
    resolved = resolved_parent / target.name
    if not resolved.is_relative_to(root_resolved) or resolved == root_resolved:
        raise WorktreePathError("regression test path resolves outside the worktree")
    if resolved.is_symlink() or not resolved.exists() or not resolved.is_file():
        return None
    try:
        return resolved.read_bytes()
    except OSError:
        return None


def _parse_name_only(output: str) -> list[str]:
    return sorted({line.strip().replace("\\", "/") for line in output.splitlines() if line.strip()})


class IsolatedWorktree:
    """A temporary linked worktree that is safe to mutate and always cleaned up."""

    def __init__(
        self,
        *,
        source_checkout: Path,
        path: Path,
        parent_dir: Path,
        branch: str,
        base_commit: str,
        timeout_seconds: float = WORKTREE_GIT_TIMEOUT_SECONDS,
    ) -> None:
        self.source_checkout = source_checkout
        self.path = path
        self.parent_dir = parent_dir
        self.branch = branch
        self.base_commit = base_commit
        self.timeout_seconds = float(timeout_seconds)
        self.changed_files: tuple[str, ...] = ()
        self.commit_sha: str | None = None

    def _safe_dirs(self) -> tuple[Path, ...]:
        if self.path.exists():
            return (self.source_checkout, self.path.resolve())
        return (self.source_checkout,)

    async def _git(
        self,
        args: Sequence[str],
        *,
        error_cls: type[WorktreeError] = WorktreeError,
        op_timeout: float | None = None,
        secrets: Sequence[str] = (),
        cwd: Path | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> str:
        return await asyncio.to_thread(
            _run_git_sync,
            args,
            cwd=cwd if cwd is not None else self.path,
            safe_dirs=self._safe_dirs(),
            timeout=op_timeout if op_timeout is not None else self.timeout_seconds,
            secrets=secrets,
            error_cls=error_cls,
            extra_env=extra_env,
        )

    async def apply_patch(
        self,
        *,
        unified_diff: str,
        regression_test_path: str,
        regression_test_code: str,
        target_files: Sequence[str],
        regression_test_sha256: str | None = None,
    ) -> tuple[str, ...]:
        """Check, apply, and verify the exact approved patch and regression test.

        ``git apply --check`` runs first. Only when it succeeds is the same patch
        applied, followed by the exact regression test bytes. The changed paths
        are then compared with ``target_files + regression_test_path``.

        An already-present regression test whose exact bytes are unchanged from
        the base commit legitimately produces no Git diff, so it may be absent
        from ``git diff --name-only HEAD`` only after its on-disk bytes (and
        optional approved SHA-256) match the approved test content.
        """

        if not isinstance(unified_diff, str) or not unified_diff.strip():
            raise WorktreeApplyError("unified_diff must be a non-empty string")
        if not isinstance(regression_test_code, str) or not regression_test_code.strip():
            raise WorktreeApplyError("regression_test_code must be a non-empty string")
        if not isinstance(target_files, Sequence) or isinstance(target_files, (str, bytes)):
            raise WorktreeApplyError("target_files must be a sequence of paths")
        if not target_files:
            raise WorktreeApplyError("target_files must not be empty")

        approved_test_bytes = regression_test_code.encode("utf-8")
        expected_test_sha = hashlib.sha256(approved_test_bytes).hexdigest()
        if regression_test_sha256 is not None:
            if (
                not isinstance(regression_test_sha256, str)
                or re.fullmatch(r"[0-9a-f]{64}", regression_test_sha256) is None
            ):
                raise WorktreeApplyError(
                    "regression_test_sha256 must be 64 lowercase hex characters"
                )
            if expected_test_sha != regression_test_sha256:
                raise WorktreeApplyError("regression_test_code does not match approved test_sha256")

        normalized_targets: list[str] = []
        for raw in target_files:
            normalized = _normalize_relative_path(raw)
            if normalized not in normalized_targets:
                normalized_targets.append(normalized)
        test_path = _normalize_relative_path(regression_test_path)
        expected = sorted({*normalized_targets, test_path})

        patch_file = self.parent_dir / "approved.patch"
        await asyncio.to_thread(_write_bytes, patch_file, unified_diff.encode("utf-8"))
        await self._git(
            ["apply", "--check", "--whitespace=nowarn", str(patch_file)],
            error_cls=WorktreeApplyError,
        )
        await self._git(
            ["apply", "--whitespace=nowarn", str(patch_file)],
            error_cls=WorktreeApplyError,
        )
        # Capture the files touched by the approved unified diff before the
        # regression test is written so they can never disappear from the final
        # changed-file set.
        await self._git(["add", "-A", "--", "."], error_cls=WorktreeApplyError)
        diff_files = set(
            _parse_name_only(
                await self._git(
                    ["diff", "--name-only", "HEAD"], error_cls=WorktreeVerificationError
                )
            )
        )
        await asyncio.to_thread(_write_regression_test, self.path, test_path, regression_test_code)
        await self._git(["add", "-A", "--", "."], error_cls=WorktreeApplyError)
        changed_output = await self._git(
            ["diff", "--name-only", "HEAD"], error_cls=WorktreeVerificationError
        )
        changed = _parse_name_only(changed_output)

        on_disk_test = await asyncio.to_thread(_read_regression_test_bytes, self.path, test_path)
        if on_disk_test is None:
            raise WorktreeVerificationError(
                "worktree changed files do not match the approved change set "
                f"(missing: {test_path})"
            )
        actual_test_sha = hashlib.sha256(on_disk_test).hexdigest()
        if on_disk_test != approved_test_bytes or actual_test_sha != expected_test_sha:
            raise WorktreeVerificationError(
                "regression test content in worktree does not match the approved test_sha256"
            )

        expected_set = set(expected)
        changed_set = set(changed)
        unexpected = sorted(changed_set - expected_set)
        missing = sorted(expected_set - changed_set)
        missing_diff = sorted(diff_files - changed_set)

        # The regression test may be absent from `git diff` only when it already
        # existed at the base commit and its on-disk bytes (verified above) match
        # the approved content exactly.
        if (
            missing == [test_path]
            and test_path not in diff_files
            and await self._path_exists_at_base(test_path)
        ):
            missing = []
        if missing_diff:
            missing = sorted(set(missing) | set(missing_diff))
        if missing or unexpected:
            details: list[str] = []
            if missing:
                details.append(f"missing: {', '.join(missing)}")
            if unexpected:
                details.append(f"unexpected: {', '.join(unexpected)}")
            raise WorktreeVerificationError(
                "worktree changed files do not match the approved change set"
                + (f" ({'; '.join(details)})" if details else "")
            )
        self.changed_files = tuple(changed)
        return self.changed_files

    async def _path_exists_at_base(self, relative_path: str) -> bool:
        try:
            await self._git(
                ["cat-file", "-e", f"HEAD:{relative_path}"],
                error_cls=WorktreeVerificationError,
            )
        except WorktreeVerificationError:
            return False
        return True

    async def commit(self, message: str) -> str:
        """Commit the verified change on the temporary branch (hooks disabled)."""

        if not isinstance(message, str) or not message.strip():
            raise WorktreeError("commit message must be a non-empty string")
        clean_message = scrub_text(message.strip())[:MAX_COMMIT_MESSAGE_CHARS]
        await self._git(
            [
                "-c",
                "user.name=SentinelOS",
                "-c",
                "user.email=sentinelos@users.noreply.github.com",
                "commit",
                "--no-verify",
                "-m",
                clean_message,
            ],
            error_cls=WorktreeError,
        )
        sha = (await self._git(["rev-parse", "HEAD"], error_cls=WorktreeError)).strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", sha):
            raise WorktreeError("git commit did not return a valid commit SHA")
        self.commit_sha = sha
        return sha

    async def origin_url(self) -> str | None:
        """Return the configured ``origin`` URL without ever logging credentials."""

        try:
            value = await self._git(["remote", "get-url", "origin"], error_cls=WorktreeError)
        except WorktreeError:
            return None
        cleaned = value.strip()
        return cleaned or None

    async def push(
        self,
        *,
        remote: str = "origin",
        remote_url: str | None = None,
        secrets: Sequence[str] = (),
        auth_token: str | None = None,
    ) -> None:
        """Push the fix branch without force, never to a protected branch.

        ``auth_token`` is passed to Git only through ephemeral per-command
        ``GIT_CONFIG_*`` environment variables (an HTTP ``Authorization`` extra
        header). It is never embedded in the remote URL, written to
        ``.git/config``, or placed on the command line.
        """

        branch = validate_fix_branch(self.branch)
        target = (remote_url or remote).strip()
        if not target or target.startswith("-"):
            raise WorktreePushError("push remote must be a non-empty name or URL")
        if remote_url is None and not _REMOTE_NAME_RE.fullmatch(target):
            raise WorktreePushError("push remote name is invalid")
        scheme = urlsplit(target).scheme.lower()
        if scheme in {"http", "https"} and "@" in urlsplit(target).netloc:
            raise WorktreePushError(
                "push remote URL must not contain embedded credentials; use auth_token"
            )
        display = _sanitize_remote_display(target, secrets)
        refspec = f"refs/heads/{branch}:refs/heads/{branch}"
        extra_env: dict[str, str] | None = None
        clean_token = auth_token.strip() if isinstance(auth_token, str) else ""
        all_secrets: list[str] = list(secrets)
        if clean_token:
            if scheme not in {"http", "https"}:
                raise WorktreePushError("auth_token requires an http(s) push remote")
            encoded = base64.b64encode(f"x-access-token:{clean_token}".encode()).decode("ascii")
            header = f"Authorization: Basic {encoded}"
            parsed = urlsplit(target)
            base_url = f"{parsed.scheme}://{parsed.netloc}/"
            extra_env = {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": f"http.{base_url}.extraheader",
                "GIT_CONFIG_VALUE_0": header,
            }
            all_secrets.extend([clean_token, encoded, header])
        try:
            await self._git(
                ["push", target, refspec],
                error_cls=WorktreePushError,
                op_timeout=WORKTREE_PUSH_TIMEOUT_SECONDS,
                secrets=all_secrets,
                extra_env=extra_env,
            )
        except WorktreePushError as exc:
            raise WorktreePushError(
                _sanitize_git_text(f"push failed for {display}: {exc}", all_secrets)
            ) from exc


def _cleanup_worktree_sync(
    *,
    source_checkout: Path,
    worktree_path: Path,
    parent_dir: Path,
    branch: str,
) -> None:
    """Unconditional cleanup: git worktree remove, directory fallback, branch delete."""

    safe_dirs = (source_checkout,)
    with contextlib.suppress(Exception):
        _run_git_sync(
            ["worktree", "remove", "--force", str(worktree_path)],
            cwd=source_checkout,
            safe_dirs=safe_dirs,
            timeout=WORKTREE_CLEANUP_TIMEOUT_SECONDS,
        )
    with contextlib.suppress(Exception):
        if worktree_path.exists():
            _remove_tree(worktree_path)
    with contextlib.suppress(Exception):
        _run_git_sync(
            ["worktree", "prune"],
            cwd=source_checkout,
            safe_dirs=safe_dirs,
            timeout=WORKTREE_CLEANUP_TIMEOUT_SECONDS,
        )
    # Deleting the local temp branch never deletes the remote branch/PR head.
    with contextlib.suppress(Exception):
        _run_git_sync(
            ["branch", "-D", branch],
            cwd=source_checkout,
            safe_dirs=safe_dirs,
            timeout=WORKTREE_CLEANUP_TIMEOUT_SECONDS,
        )
    with contextlib.suppress(Exception):
        if parent_dir.exists():
            _remove_tree(parent_dir)


@asynccontextmanager
async def isolated_worktree(
    source_checkout: str | Path,
    *,
    short_id: str | None = None,
    branch_name: str | None = None,
    base_ref: str = "HEAD",
    base_tmp_dir: str | Path | None = None,
    timeout_seconds: float = WORKTREE_GIT_TIMEOUT_SECONDS,
) -> AsyncIterator[IsolatedWorktree]:
    """Create a temporary fix worktree and always remove it in ``finally``.

    The source checkout is only read: ``git worktree add`` creates linked metadata
    and a new branch, but never changes the source working tree or its current
    branch. The temporary worktree directory and local temp branch are removed on
    exit, including when the body raises.
    """

    if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")
    source = Path(source_checkout).expanduser()  # noqa: ASYNC240
    try:
        source_resolved = source.resolve(strict=True)
    except OSError as exc:
        raise WorktreePathError("source checkout does not exist") from exc
    if not source_resolved.is_dir():
        raise WorktreePathError("source checkout must be a directory")

    inside = await asyncio.to_thread(
        _run_git_sync,
        ["rev-parse", "--is-inside-work-tree"],
        cwd=source_resolved,
        safe_dirs=(source_resolved,),
        timeout=float(timeout_seconds),
    )
    if inside.strip().lower() != "true":
        raise WorktreePathError("source checkout is not a Git working tree")

    if branch_name is None:
        if short_id is None:
            raise WorktreePathError("short_id is required when branch_name is omitted")
        branch = WORKTREE_BRANCH_PREFIX + _normalize_short_id(short_id)
    else:
        branch = validate_fix_branch(branch_name)

    clean_base_ref = validate_git_ref(base_ref)
    base_commit = (
        await asyncio.to_thread(
            _run_git_sync,
            ["rev-parse", "--verify", f"{clean_base_ref}^{{commit}}"],
            cwd=source_resolved,
            safe_dirs=(source_resolved,),
            timeout=float(timeout_seconds),
        )
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", base_commit):
        raise WorktreeError("base ref did not resolve to a commit SHA")

    parent_path: Path | None = None
    if base_tmp_dir is not None:
        parent_path = Path(base_tmp_dir).expanduser().resolve()  # noqa: ASYNC240
        parent_path.mkdir(parents=True, exist_ok=True)
    parent_dir = Path(  # noqa: ASYNC240
        tempfile.mkdtemp(
            prefix="sentinelos-worktree-",
            dir=str(parent_path) if parent_path is not None else None,
        )
    ).resolve()  # noqa: ASYNC240
    worktree_path = parent_dir / "repo"
    created = False
    try:
        await asyncio.to_thread(
            _run_git_sync,
            ["worktree", "add", "-b", branch, str(worktree_path), base_commit],
            cwd=source_resolved,
            safe_dirs=(source_resolved,),
            timeout=float(timeout_seconds),
        )
        created = True
        if not worktree_path.exists():
            raise WorktreeError("git worktree add did not create the worktree directory")
        yield IsolatedWorktree(
            source_checkout=source_resolved,
            path=worktree_path.resolve(),
            parent_dir=parent_dir,
            branch=branch,
            base_commit=base_commit,
            timeout_seconds=float(timeout_seconds),
        )
    finally:
        if created or worktree_path.exists() or parent_dir.exists():
            await asyncio.to_thread(
                _cleanup_worktree_sync,
                source_checkout=source_resolved,
                worktree_path=worktree_path,
                parent_dir=parent_dir,
                branch=branch,
            )


temporary_worktree = isolated_worktree


__all__: Sequence[str] = (
    "IsolatedWorktree",
    "PROTECTED_BRANCHES",
    "WORKTREE_BRANCH_PREFIX",
    "WORKTREE_CLEANUP_TIMEOUT_SECONDS",
    "WORKTREE_GIT_TIMEOUT_SECONDS",
    "WORKTREE_PUSH_TIMEOUT_SECONDS",
    "WorktreeApplyError",
    "WorktreeError",
    "WorktreePathError",
    "WorktreePushError",
    "WorktreeVerificationError",
    "isolated_worktree",
    "temporary_worktree",
    "validate_fix_branch",
)
