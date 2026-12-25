"""Read-only repository evidence helpers and worker-only shallow clones.

Safety properties enforced by this module:

* Investigation is strictly **read-only**. Helpers only invoke read-only Git
  commands (with ``GIT_OPTIONAL_LOCKS=0``) and never modify repository content
  or global Git configuration.
* Path containment is symlink-safe: paths are resolved and must stay inside the
  configured ``SENTINELOS_REPOSITORY_ROOT`` checkout, and relative reads must
  stay inside the checkout itself. Traversal (``..``), absolute escapes, Git
  internals (``.git``) and symlink/junction escapes are rejected.
* Every Git subprocess invocation is scoped with
  ``-c safe.directory=<exact checkout path>``; no global config is touched.
* ``shallow_clone`` is worker-only: it uses
  ``git clone --depth=20 --filter=blob:none`` into a per-clone temp directory
  (``tempfile.mkdtemp(prefix="sentinelos-")``) and always removes it in
  ``finally:``, including when cloning or the body raises.
* ``ephemeral_apply_checkout`` is the explicit approval-delivery exception for
  API containers without the worker's local checkout. It uses the same shallow
  clone limits into ``tempfile.TemporaryDirectory(prefix="sentinelos-apply-")``
  and always removes it in ``finally:``.
* Access tokens are scrubbed from every clone/push error message and subprocess
  output before they can be logged or raised. ``ephemeral_apply_checkout``
  supplies HTTP auth only through a per-command ``GIT_CONFIG_*`` extraHeader,
  never embedded in remote URLs or written to ``.git/config``.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

from app.security import scrub_text
from app.settings import get_settings

MAX_COMMIT_LIMIT = 100
DEFAULT_GIT_TIMEOUT_SECONDS = 30.0
DEFAULT_CLONE_TIMEOUT_SECONDS = 120.0
MAX_SNIPPET_FILE_BYTES = 2_000_000
MAX_GIT_ERROR_CHARS = 1200

MANIFEST_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "requirements.txt",
    "package.json",
    "go.mod",
)

SKIP_DIR_NAMES: frozenset[str] = frozenset(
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

SYMBOL_SKIP_DIR_NAMES: frozenset[str] = SKIP_DIR_NAMES | frozenset(
    {
        "test",
        "tests",
        "testing",
        "docs",
        "doc",
        "documentation",
        "examples",
        "example",
        "site-packages",
    }
)
MAX_SYMBOL_CANDIDATES = 24
MAX_SYMBOL_RESULTS = 12
MAX_SYMBOL_FILES_SCANNED = 1200
MAX_SYMBOL_FILE_BYTES = 512_000
MAX_SYMBOL_TOTAL_SCAN_BYTES = 8_000_000
SYMBOL_SNIPPET_MAX_LINES = 120
SYMBOL_SNIPPET_MAX_CHARS = 6000

_QUERY_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_SYMBOL_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,63}")
_SYMBOL_FROM_IMPORT_RE = re.compile(r"\bfrom\s+[A-Za-z_][\w.]*\s+import\s+([^\n]+)")
_SYMBOL_DEF_OR_CLASS_RE = re.compile(r"\b(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]{1,63})")
_SYMBOL_DECORATOR_RE = re.compile(r"@([A-Za-z_][\w.]*)")
_SYMBOL_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,63})\s*\(")
_PY_DEF_LINE_RE = re.compile(r"^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(")
_PY_CLASS_LINE_RE = re.compile(r"^[ \t]*class[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b")
_SYMBOL_STOPWORDS: frozenset[str] = frozenset(
    {
        "assert",
        "async",
        "await",
        "bool",
        "break",
        "bytes",
        "callable",
        "class",
        "continue",
        "def",
        "del",
        "dict",
        "elif",
        "else",
        "except",
        "false",
        "finally",
        "float",
        "for",
        "from",
        "global",
        "if",
        "import",
        "in",
        "int",
        "is",
        "lambda",
        "len",
        "list",
        "map",
        "none",
        "nonlocal",
        "not",
        "object",
        "open",
        "or",
        "pass",
        "print",
        "raise",
        "range",
        "return",
        "reversed",
        "self",
        "set",
        "sorted",
        "str",
        "super",
        "true",
        "try",
        "tuple",
        "type",
        "valueerror",
        "assertionerror",
        "lookuperror",
        "overflowerror",
        "typeerror",
        "keyerror",
        "attributeerror",
        "runtimeerror",
        "exception",
        "error",
        "line",
        "file",
        "test",
        "tests",
        "the",
        "and",
        "with",
        "this",
        "that",
        "into",
        "after",
        "before",
        "when",
        "while",
        "should",
        "must",
        "never",
        "always",
        "returns",
        "raises",
        "leaves",
        "append",
        "extend",
        "items",
        "keys",
        "values",
        "get",
    }
)
_QUERY_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "error",
        "line",
        "file",
        "test",
        "tests",
        "self",
        "return",
        "import",
        "class",
        "true",
        "false",
        "none",
        "while",
        "during",
    }
)
_SNIPPET_TRUNCATION_MARKER = "\n...[truncated]"
_TAB = "\t"


# ===========================================================================
# Typed errors
# ===========================================================================
class RepositoryError(Exception):
    """Base class for repository service failures."""


class RepositoryPathError(RepositoryError):
    """A path escaped its allowed root or violated the read-only path policy."""


class InvalidGitRefError(RepositoryError):
    """A Git ref argument is malformed or potentially option-injected."""


class GitCommandError(RepositoryError):
    """A Git subprocess failed; command and streams are scrubbed of secrets."""

    def __init__(
        self,
        command: str,
        returncode: int,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.command = scrub_text(command)
        self.returncode = returncode
        self.stdout = scrub_text(stdout or "")
        self.stderr = scrub_text(stderr or "")
        detail = self.stderr.strip() or self.stdout.strip()
        message = f"git command failed (exit {returncode}): {self.command[:500]}"
        if detail:
            message += f": {detail[:MAX_GIT_ERROR_CHARS]}"
        super().__init__(scrub_text(message))


class ShallowCloneError(RepositoryError):
    """Shallow clone failed; URL, streams and message never contain the token."""

    def __init__(
        self,
        message: str,
        *,
        repo_url: str,
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.repo_url = scrub_text(repo_url)
        self.returncode = returncode
        self.stdout = scrub_text(stdout or "")
        self.stderr = scrub_text(stderr or "")
        super().__init__(scrub_text(message))


@dataclass(frozen=True, slots=True)
class GitCommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class CommitInfo:
    """Read-only commit metadata (no author email is collected)."""

    sha: str
    short_sha: str
    author: str
    date: str
    subject: str
    files: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SymbolDefinition:
    """A bounded, read-only match of a likely symbol definition in source."""

    symbol: str
    kind: str
    file: str
    line: int
    snippet: str

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"


# ===========================================================================
# Secret-safe Git text helpers
# ===========================================================================
def _secret_variants(secret: str | None) -> tuple[str, ...]:
    if not secret:
        return ()
    cleaned = secret.strip()
    if not cleaned:
        return ()
    variants: list[str] = []
    for candidate in (cleaned, quote(cleaned, safe=""), quote_plus(cleaned)):
        if candidate and candidate not in variants:
            variants.append(candidate)
    return tuple(variants)


def _sanitize_git_text(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Replace known secrets (raw + URL-encoded) then apply the global scrubber."""

    cleaned = text or ""
    for secret in secrets:
        if not secret:
            continue
        for variant in _secret_variants(secret):
            cleaned = cleaned.replace(variant, "[REDACTED:TOKEN]")
    return scrub_text(cleaned)


def _sanitize_url(url: str, secrets: Sequence[str] = ()) -> str:
    """Remove URL userinfo and any token material before display/logging."""

    cleaned = url
    try:
        parsed = urlsplit(url)
    except ValueError:
        parsed = None
    if parsed is not None and parsed.scheme and "@" in parsed.netloc:
        host = parsed.netloc.rsplit("@", 1)[1]
        cleaned = urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment))
    return _sanitize_git_text(cleaned, secrets)


def _authenticated_url(repo_url: str, token: str | None) -> str:
    """Embed an installation token as basic-auth userinfo for HTTP(S) clones only."""

    if not token:
        return repo_url
    parsed = urlsplit(repo_url)
    if parsed.scheme.lower() not in {"http", "https"}:
        return repo_url
    host = parsed.netloc.rsplit("@", 1)[-1]
    if not host:
        raise RepositoryError("repo_url is missing a host")
    netloc = f"x-access-token:{quote(token, safe='')}@{host}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


# ===========================================================================
# Path containment (symlink-safe)
# ===========================================================================
def validate_repository_root(root: str | Path | None = None) -> Path:
    """Resolve ``SENTINELOS_REPOSITORY_ROOT`` (or an explicit root) to an existing dir."""

    raw: Path = Path(root) if root is not None else Path(get_settings().sentinelos_repository_root)
    if not str(raw).strip():
        raise RepositoryPathError("repository root must not be empty")
    try:
        resolved = raw.expanduser().resolve()
    except OSError as exc:
        raise RepositoryPathError("repository root could not be resolved") from exc
    if not resolved.exists() or not resolved.is_dir():
        raise RepositoryPathError("repository root does not exist or is not a directory")
    return resolved


def _path_segments(raw: str) -> list[str]:
    return [part for part in re.split(r"[\\/]+", raw) if part not in ("", ".")]


def ensure_within_root(
    root: str | Path,
    candidate: str | Path,
    *,
    allow_root: bool = True,
) -> Path:
    """Resolve ``candidate`` and require it to reside inside ``root``.

    Rejects ``..`` segments, NUL bytes, foreign Windows absolute paths on POSIX,
    and symlink/junction escapes after resolution. ``allow_root=False`` also
    rejects the root directory itself.
    """

    root_path = validate_repository_root(root)
    raw = str(candidate)
    if not raw or "\x00" in raw:
        raise RepositoryPathError("path must be non-empty and must not contain NUL bytes")
    if ".." in re.split(r"[\\/]+", raw):
        raise RepositoryPathError("path traversal ('..') is not allowed")
    if os.name != "nt":
        windows = PureWindowsPath(raw)
        # On POSIX, PureWindowsPath treats a leading '/' of every valid POSIX
        # absolute path as a Windows root ('\\'), so ``windows.root`` must not
        # be used here. Reject only Windows drive/UNC prefixes and paths rooted
        # with a backslash, which cannot be valid POSIX absolute paths.
        if windows.drive or raw.startswith("\\"):
            raise RepositoryPathError("absolute path resolves outside the allowed root")

    candidate_path = Path(raw)
    if not candidate_path.is_absolute():
        candidate_path = root_path / candidate_path
    try:
        resolved = candidate_path.resolve()
    except OSError as exc:
        raise RepositoryPathError("path could not be resolved") from exc
    if not resolved.is_relative_to(root_path) or (not allow_root and resolved == root_path):
        raise RepositoryPathError("path resolves outside the allowed repository root")
    return resolved


def _normalize_relative_path(raw: str | Path) -> str:
    """Validate and normalize a repository-relative POSIX-style path."""

    text = str(raw)
    if not text.strip() or "\x00" in text:
        raise RepositoryPathError("relative path must be non-empty and free of NUL bytes")
    if any(ord(ch) < 32 for ch in text):
        raise RepositoryPathError("relative path must not contain control characters")
    if Path(text).is_absolute() or text.startswith(("/", "\\")):
        raise RepositoryPathError("absolute paths are not allowed")
    windows = PureWindowsPath(text)
    if windows.drive or windows.root:
        raise RepositoryPathError("absolute paths are not allowed")
    normalized = text.replace("\\", "/")
    segments = normalized.split("/")
    if any(segment == ".." for segment in segments):
        raise RepositoryPathError("path traversal ('..') is not allowed")
    if any(segment == ".git" for segment in segments):
        raise RepositoryPathError("access to .git internals is not allowed")
    cleaned = [segment for segment in segments if segment not in ("", ".")]
    if not cleaned:
        raise RepositoryPathError("relative path must identify a path inside the checkout")
    return "/".join(cleaned)


def resolve_checkout_path(
    checkout: str | Path,
    repository_root: str | Path | None = None,
) -> Path:
    """Resolve a checkout path and verify it is inside the repository root."""

    root_path = validate_repository_root(repository_root)
    resolved = ensure_within_root(root_path, checkout, allow_root=True)
    if not resolved.exists() or not resolved.is_dir():
        raise RepositoryPathError("checkout directory does not exist or is not a directory")
    return resolved


def _resolve_relative_inside(checkout_resolved: Path, relative_path: str | Path) -> Path:
    rel = _normalize_relative_path(relative_path)
    try:
        candidate = checkout_resolved.joinpath(*rel.split("/")).resolve()
    except OSError as exc:
        raise RepositoryPathError("path could not be resolved") from exc
    if not candidate.is_relative_to(checkout_resolved) or candidate == checkout_resolved:
        raise RepositoryPathError("path resolves outside the repository checkout")
    relative_resolved = candidate.relative_to(checkout_resolved)
    if ".git" in relative_resolved.parts:
        raise RepositoryPathError("access to .git internals is not allowed")
    return candidate


def resolve_repository_path(
    checkout: str | Path,
    relative_path: str | Path,
    *,
    repository_root: str | Path | None = None,
) -> Path:
    """Resolve a user-supplied relative path inside a validated checkout."""

    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    return _resolve_relative_inside(checkout_resolved, relative_path)


# ===========================================================================
# Git ref validation and subprocess runner (read-only, scoped safe.directory)
# ===========================================================================
def validate_git_ref(ref: str) -> str:
    """Validate a single Git ref/revision argument (never an option or range)."""

    if not isinstance(ref, str):
        raise InvalidGitRefError("git ref must be a string")
    value = ref.strip()
    if not value or len(value) > 255:
        raise InvalidGitRefError("git ref must be between 1 and 255 characters")
    if value.startswith("-"):
        raise InvalidGitRefError("git ref must not start with '-'")
    if ".." in value or "@{" in value:
        raise InvalidGitRefError("git ref ranges/reflog syntax are not allowed")
    forbidden = set("\\:?*[ \t\r\n\x00\x7f")
    if any(ch in forbidden or ord(ch) < 32 for ch in value):
        raise InvalidGitRefError("git ref contains forbidden characters")
    return value


def _literal_pathspecs(paths: Sequence[str] | None) -> list[str]:
    if not paths:
        return []
    return [f":(top,literal){_normalize_relative_path(path)}" for path in paths]


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
        }
    )
    return env


def _format_command(argv: Sequence[str], secrets: Sequence[str] = ()) -> str:
    rendered: list[str] = []
    for arg in argv:
        text = _sanitize_git_text(str(arg), secrets)
        if any(ch.isspace() for ch in text):
            rendered.append(f'"{text}"')
        else:
            rendered.append(text)
    return " ".join(rendered)


def _run_git(
    args: Sequence[str],
    *,
    checkout_resolved: Path,
    cwd: Path | None = None,
    timeout: float = DEFAULT_GIT_TIMEOUT_SECONDS,
    secrets: Sequence[str] = (),
    extra_env: Mapping[str, str] | None = None,
) -> GitCommandResult:
    """Run one read-only Git command with scoped ``safe.directory``.

    No global Git configuration is ever modified: ``safe.directory`` is passed
    for this subprocess invocation only (plus disabled credential helpers).
    """

    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    safe_dir = checkout_resolved.as_posix()
    argv = [
        "git",
        "-c",
        f"safe.directory={safe_dir}",
        "-c",
        "credential.helper=",
        "-c",
        "core.quotepath=false",
        *args,
    ]
    display_command = _format_command(argv, secrets)
    run_cwd = cwd if cwd is not None else checkout_resolved
    env = _git_env()
    if extra_env:
        env.update(extra_env)
    try:
        completed = subprocess.run(  # noqa: S603
            argv,
            cwd=str(run_cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitCommandError(
            display_command,
            -1,
            _sanitize_git_text("", secrets),
            f"git command timed out after {timeout} second(s)",
        ) from exc
    except OSError as exc:
        raise RepositoryError(
            _sanitize_git_text(
                f"git executable could not be started: {type(exc).__name__}", secrets
            )
        ) from exc

    stdout = completed.stdout.decode("utf-8", errors="replace") if completed.stdout else ""
    stderr = completed.stderr.decode("utf-8", errors="replace") if completed.stderr else ""
    if completed.returncode != 0:
        raise GitCommandError(
            display_command,
            completed.returncode,
            _sanitize_git_text(stdout, secrets),
            _sanitize_git_text(stderr, secrets),
        )
    return GitCommandResult(returncode=completed.returncode, stdout=stdout, stderr=stderr)


# ===========================================================================
# Read-only helpers
# ===========================================================================
def get_recent_commits(
    checkout: str | Path,
    *,
    limit: int = 20,
    paths: Sequence[str] | None = None,
    repository_root: str | Path | None = None,
) -> list[CommitInfo]:
    """Return recent commits (optionally touching only ``paths``).

    Read-only: uses ``git log`` with a machine-readable format, scoped
    ``safe.directory`` and ``GIT_OPTIONAL_LOCKS=0``.
    """

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    effective_limit = min(limit, MAX_COMMIT_LIMIT)
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    pathspecs = _literal_pathspecs(paths)
    args = [
        "log",
        "--no-color",
        "--no-decorate",
        "--no-show-signature",
        f"--max-count={effective_limit}",
        "--format=%x1e%H%x1f%h%x1f%an%x1f%aI%x1f%s",
        "--name-only",
    ]
    if pathspecs:
        args.extend(["--", *pathspecs])
    result = _run_git(args, checkout_resolved=checkout_resolved)

    commits: list[CommitInfo] = []
    for raw_record in result.stdout.split("\x1e"):
        record = raw_record.strip("\r\n")
        if not record.strip():
            continue
        lines = record.splitlines()
        fields = lines[0].split("\x1f", 4)
        if len(fields) < 5:
            continue
        sha, short_sha, author, date, subject = fields
        commits.append(
            CommitInfo(
                sha=sha.strip(),
                short_sha=short_sha.strip(),
                author=scrub_text(author.strip()),
                date=date.strip(),
                subject=scrub_text(subject.strip()),
                files=tuple(scrub_text(path.strip()) for path in lines[1:] if path.strip()),
            )
        )
    return commits[:effective_limit]


def get_diff(
    checkout: str | Path,
    *,
    base_ref: str | None = None,
    head_ref: str | None = None,
    paths: Sequence[str] | None = None,
    max_chars: int = 20_000,
    repository_root: str | Path | None = None,
) -> str:
    """Return a bounded, read-only unified diff.

    * Both ``base_ref`` and ``head_ref``: ``git diff base_ref head_ref``.
    * Only ``base_ref``: ``git diff base_ref`` (against the working tree).
    * Otherwise: patch of ``head_ref`` (or ``HEAD``) via ``git show``.
    """

    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars < 1:
        raise ValueError("max_chars must be a positive integer")
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    base = validate_git_ref(base_ref) if base_ref is not None else None
    head = validate_git_ref(head_ref) if head_ref is not None else None
    pathspecs = _literal_pathspecs(paths)
    if base is not None and head is not None:
        args = ["diff", "--no-color", "--no-ext-diff", base, head]
    elif base is not None:
        args = ["diff", "--no-color", "--no-ext-diff", base]
    else:
        args = ["show", "--no-color", "--no-ext-diff", "--format=", "--patch", head or "HEAD"]
    if pathspecs:
        args.extend(["--", *pathspecs])
    result = _run_git(args, checkout_resolved=checkout_resolved)
    diff = result.stdout.strip("\n")
    return _truncate_text(diff, max_chars)


def _truncate_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= len(_SNIPPET_TRUNCATION_MARKER):
        return text[:max_chars]
    keep = max_chars - len(_SNIPPET_TRUNCATION_MARKER)
    return text[:keep] + _SNIPPET_TRUNCATION_MARKER


def _read_file_snippet_resolved(
    checkout_resolved: Path,
    relative_path: str | Path,
    *,
    start_line: int,
    end_line: int | None,
    max_chars: int,
) -> str:
    resolved = _resolve_relative_inside(checkout_resolved, relative_path)
    if not resolved.is_file():
        raise FileNotFoundError(f"file not found in checkout: {relative_path}")
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise RepositoryPathError("file metadata could not be read") from exc
    if size > MAX_SNIPPET_FILE_BYTES:
        raise RepositoryPathError("file is too large for a read-only snippet")
    try:
        raw = resolved.read_bytes()
    except OSError as exc:
        raise RepositoryError("file could not be read") from exc
    if b"\x00" in raw[:8192]:
        return "[binary file omitted]"
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if start_line > len(lines):
        return ""
    last_line = len(lines) if end_line is None else min(end_line, len(lines))
    selected = lines[start_line - 1 : last_line]
    return _truncate_text("\n".join(selected), max_chars)


def read_file_snippet(
    checkout: str | Path,
    relative_path: str | Path,
    *,
    start_line: int = 1,
    end_line: int | None = None,
    max_chars: int = 8_000,
    repository_root: str | Path | None = None,
) -> str:
    """Read a bounded, read-only text snippet from inside a validated checkout."""

    if not isinstance(start_line, int) or isinstance(start_line, bool) or start_line < 1:
        raise ValueError("start_line must be an integer >= 1")
    if end_line is not None and (
        not isinstance(end_line, int) or isinstance(end_line, bool) or end_line < start_line
    ):
        raise ValueError("end_line must be an integer >= start_line")
    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars < 1:
        raise ValueError("max_chars must be a positive integer")
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    return _read_file_snippet_resolved(
        checkout_resolved,
        relative_path,
        start_line=start_line,
        end_line=end_line,
        max_chars=max_chars,
    )


def _extract_query_tokens(query: str | Sequence[str]) -> list[str]:
    raw_parts: list[str] = []
    if isinstance(query, str):
        raw_parts.append(query)
    else:
        raw_parts.extend(str(item) for item in query)
    tokens: list[str] = []
    for part in raw_parts:
        for match in _QUERY_TOKEN_RE.findall(part):
            token = match.lower()
            if token in _QUERY_STOPWORDS or token in tokens:
                continue
            tokens.append(token)
    return tokens


def find_related_files(
    checkout: str | Path,
    query: str | Sequence[str],
    *,
    max_results: int = 20,
    max_files_scanned: int = 800,
    max_file_bytes: int = 96_000,
    repository_root: str | Path | None = None,
) -> list[str]:
    """Rank repo-relative files by path and bounded content token matches.

    Read-only: walks the checkout without following symlinks, verifies every
    resolved file stays inside the checkout, skips VCS/dependency/cache dirs,
    and caps the number and size of files inspected.
    """

    if not isinstance(max_results, int) or max_results < 1:
        raise ValueError("max_results must be a positive integer")
    if not isinstance(max_files_scanned, int) or max_files_scanned < 1:
        raise ValueError("max_files_scanned must be a positive integer")
    if not isinstance(max_file_bytes, int) or max_file_bytes < 1:
        raise ValueError("max_file_bytes must be a positive integer")
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    tokens = _extract_query_tokens(query)
    if not tokens:
        return []

    scored: list[tuple[int, str]] = []
    scanned = 0
    for current_root, dirnames, filenames in os.walk(
        checkout_resolved, topdown=True, followlinks=False
    ):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in SKIP_DIR_NAMES:
                continue
            candidate_dir = current_path / dirname
            try:
                resolved_dir = candidate_dir.resolve()
            except OSError:
                continue
            if not resolved_dir.is_relative_to(checkout_resolved):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if scanned >= max_files_scanned:
                break
            candidate_file = current_path / filename
            try:
                resolved_file = candidate_file.resolve()
            except OSError:
                continue
            if not resolved_file.is_relative_to(checkout_resolved):
                continue
            scanned += 1
            rel_path = candidate_file.relative_to(checkout_resolved).as_posix()
            lower_rel = rel_path.lower()
            path_matches = sum(1 for token in tokens if token in lower_rel)
            score = path_matches * 10

            try:
                if resolved_file.is_file() and resolved_file.stat().st_size <= max_file_bytes:
                    raw = resolved_file.read_bytes()
                    if b"\x00" not in raw[:4096]:
                        text_lower = raw.decode("utf-8", errors="ignore").lower()
                        for token in tokens:
                            occurrences = text_lower.count(token)
                            if occurrences:
                                score += 1 + min(occurrences - 1, 2)
            except OSError:
                pass

            if score > 0:
                scored.append((score, rel_path))
        if scanned >= max_files_scanned:
            break

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [path for _score, path in scored[:max_results]]


def _extract_symbol_candidates(
    text: str,
    *,
    title: str = "",
    max_symbols: int = MAX_SYMBOL_CANDIDATES,
) -> list[str]:
    """Extract bounded, likely Python symbol names from incident text."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    candidates: list[str] = []
    seen: set[str] = set()

    def add(raw: str) -> None:
        if len(candidates) >= max_symbols:
            return
        token = raw.strip()
        if not token or len(token) < 2 or len(token) > 64:
            return
        if not token.isidentifier() or token in seen:
            return
        if token.lower() in _SYMBOL_STOPWORDS:
            return
        if token.startswith("test_"):
            return
        seen.add(token)
        candidates.append(token)

    # Priority 1: explicit code-like contexts (defs/classes, imports, decorators, calls).
    for match in _SYMBOL_DEF_OR_CLASS_RE.finditer(text):
        add(match.group(1))
    for match in _SYMBOL_FROM_IMPORT_RE.finditer(text):
        imported = match.group(1).strip()
        if imported.startswith("("):
            end = imported.find(")")
            if end != -1:
                imported = imported[1:end]
        for part in imported.split(","):
            names = [piece.strip() for piece in re.split(r"\s+as\s+", part)]
            for name in names:
                add(name.split(".")[-1])
    for match in _SYMBOL_DECORATOR_RE.finditer(text):
        add(match.group(1).split(".")[-1])
    for match in _SYMBOL_CALL_RE.finditer(text):
        add(match.group(1))

    # Priority 2: snake_case / CamelCase identifiers anywhere in the incident text.
    for token in _SYMBOL_IDENTIFIER_RE.findall(text):
        if "_" in token or (not token.islower() and not token.isupper()):
            add(token)

    # Priority 3: plain title words are a bounded fallback for prose titles.
    for token in _SYMBOL_IDENTIFIER_RE.findall(title or ""):
        if token.islower() and len(token) >= 3:
            add(token)
    return candidates


def _is_link_path(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(callable(is_junction) and is_junction())
    except OSError:
        return True


def _symbol_definition_snippet(source_lines: Sequence[str], line_number: int) -> str:
    """Return a bounded window starting at ``line_number`` (~120 lines max)."""

    start = max(0, line_number - 1)
    window = source_lines[start : start + SYMBOL_SNIPPET_MAX_LINES]
    return _truncate_text(scrub_text("\n".join(window)), SYMBOL_SNIPPET_MAX_CHARS)


def find_symbol_definitions(
    checkout: str | Path,
    text: str,
    *,
    title: str = "",
    max_symbols: int = MAX_SYMBOL_CANDIDATES,
    max_results: int = MAX_SYMBOL_RESULTS,
    max_files_scanned: int = MAX_SYMBOL_FILES_SCANNED,
    max_file_bytes: int = MAX_SYMBOL_FILE_BYTES,
    max_total_scan_bytes: int = MAX_SYMBOL_TOTAL_SCAN_BYTES,
    repository_root: str | Path | None = None,
) -> list[SymbolDefinition]:
    """Safely locate bounded ``def <sym>`` / ``class <sym>`` source definitions.

    Read-only and symlink-safe: walks only regular files under the checkout,
    skips hidden/test/docs/VCS/cache directories, never follows or reads
    symlinks/junctions, and caps file count, per-file bytes and total bytes
    scanned. Results are ranked by candidate priority then path and line.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not isinstance(title, str):
        raise TypeError("title must be a string")
    for name, value in (
        ("max_symbols", max_symbols),
        ("max_results", max_results),
        ("max_files_scanned", max_files_scanned),
        ("max_file_bytes", max_file_bytes),
        ("max_total_scan_bytes", max_total_scan_bytes),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    candidates = _extract_symbol_candidates(text, title=title, max_symbols=max_symbols)
    if not candidates:
        return []
    candidate_rank = {name: index for index, name in enumerate(candidates)}
    matches: list[tuple[int, str, int, SymbolDefinition]] = []
    per_symbol_counts: dict[str, int] = {}
    files_scanned = 0
    total_bytes = 0

    for current_root, dirnames, filenames in os.walk(
        checkout_resolved, topdown=True, followlinks=False
    ):
        if files_scanned >= max_files_scanned or total_bytes >= max_total_scan_bytes:
            break
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname.startswith(".") or dirname in SYMBOL_SKIP_DIR_NAMES:
                continue
            candidate_dir = current_path / dirname
            if _is_link_path(candidate_dir):
                continue
            try:
                resolved_dir = candidate_dir.resolve()
            except OSError:
                continue
            if resolved_dir.is_relative_to(checkout_resolved):
                kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if files_scanned >= max_files_scanned or total_bytes >= max_total_scan_bytes:
                break
            if filename.startswith(".") or not filename.endswith(".py"):
                continue
            candidate_file = current_path / filename
            if _is_link_path(candidate_file):
                continue
            try:
                resolved_file = candidate_file.resolve()
                if not resolved_file.is_relative_to(checkout_resolved):
                    continue
                if not resolved_file.is_file():
                    continue
                size = resolved_file.stat().st_size
                if size > max_file_bytes:
                    continue
                if total_bytes + size > max_total_scan_bytes:
                    break
                raw = resolved_file.read_bytes()
            except OSError:
                continue
            files_scanned += 1
            total_bytes += len(raw)
            if b"\x00" in raw[:4096]:
                continue
            source_text = raw.decode("utf-8", errors="ignore")
            source_lines = source_text.splitlines()
            rel_path = candidate_file.relative_to(checkout_resolved).as_posix()
            for line_number, line in enumerate(source_lines, 1):
                match = _PY_DEF_LINE_RE.match(line)
                kind = "def"
                if match is None:
                    match = _PY_CLASS_LINE_RE.match(line)
                    kind = "class"
                if match is None:
                    continue
                name = match.group(1)
                rank = candidate_rank.get(name)
                if rank is None:
                    continue
                if per_symbol_counts.get(name, 0) >= max_results:
                    continue
                per_symbol_counts[name] = per_symbol_counts.get(name, 0) + 1
                definition = SymbolDefinition(
                    symbol=name,
                    kind=kind,
                    file=rel_path,
                    line=line_number,
                    snippet=_symbol_definition_snippet(source_lines, line_number),
                )
                matches.append((rank, rel_path, line_number, definition))

    matches.sort(key=lambda item: (item[0], item[1].casefold(), item[2]))
    return [item[3] for item in matches[:max_results]]


def get_dependency_manifest(
    checkout: str | Path,
    *,
    max_chars: int = 8_000,
    repository_root: str | Path | None = None,
) -> dict[str, str]:
    """Return scrubbed excerpts of known dependency manifests found in checkout."""

    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars < 1:
        raise ValueError("max_chars must be a positive integer")
    checkout_resolved = resolve_checkout_path(checkout, repository_root)
    manifests: dict[str, str] = {}
    for name in MANIFEST_FILES:
        try:
            content = _read_file_snippet_resolved(
                checkout_resolved,
                name,
                start_line=1,
                end_line=None,
                max_chars=max_chars,
            )
        except (FileNotFoundError, RepositoryPathError, RepositoryError):
            continue
        manifests[name] = _truncate_text(scrub_text(content), max_chars)
    return manifests


# ===========================================================================
# Worker-only shallow clone with unconditional cleanup
# ===========================================================================
def _on_remove_error(func: Any, target: str, error: BaseException) -> None:
    del error
    try:
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        func(target)
    except OSError:
        pass


def _remove_tree(path: Path) -> None:
    """Best-effort unconditional recursive deletion (handles read-only Git files)."""

    for _ in range(3):
        if not path.exists():
            return
        try:
            shutil.rmtree(path, onexc=_on_remove_error)
        except OSError:
            time.sleep(0.05)
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)


def _shallow_clone_error(
    display_url: str,
    exc: GitCommandError,
    secrets: Sequence[str],
) -> ShallowCloneError:
    stderr = _sanitize_git_text(exc.stderr, secrets)
    stdout = _sanitize_git_text(exc.stdout, secrets)
    detail = stderr.strip() or stdout.strip()
    message = f"git clone failed (exit {exc.returncode}) for {display_url}"
    if detail:
        message += f": {detail[:MAX_GIT_ERROR_CHARS]}"
    return ShallowCloneError(
        message,
        repo_url=display_url,
        returncode=exc.returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _prepare_clone_dir(base_tmp_dir: str | Path | None) -> Path:
    parent_path: Path | None = None
    if base_tmp_dir is not None:
        parent_path = Path(base_tmp_dir).expanduser().resolve()
        parent_path.mkdir(parents=True, exist_ok=True)
    return Path(
        tempfile.mkdtemp(prefix="sentinelos-", dir=str(parent_path) if parent_path else None)
    ).resolve()


@asynccontextmanager
async def shallow_clone(
    repo_url: str,
    token: str | None = None,
    ref: str | None = None,
    *,
    base_tmp_dir: str | Path | None = None,
    timeout_seconds: float = DEFAULT_CLONE_TIMEOUT_SECONDS,
) -> AsyncIterator[Path]:
    """Worker-only shallow partial clone with unconditional cleanup in ``finally:``.

    Clones ``--depth=20 --filter=blob:none`` into a fresh
    ``tempfile.mkdtemp(prefix="sentinelos-")`` directory and yields its path.
    The temp directory is removed when the context exits, even if cloning or the
    caller's body raises. Never call this from the API process.
    """

    url = (repo_url or "").strip()
    if not url or any(ch.isspace() for ch in url) or url.startswith("-"):
        raise RepositoryError("repo_url must be a non-empty URL/path without whitespace")
    if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")
    clean_ref = validate_git_ref(ref) if ref is not None else None
    clean_token = token.strip() if isinstance(token, str) else None
    if not clean_token:
        clean_token = None
    secrets = _secret_variants(clean_token)
    display_url = _sanitize_url(url, secrets)

    clone_dir = await asyncio.to_thread(_prepare_clone_dir, base_tmp_dir)

    try:
        clone_url = _authenticated_url(url, clean_token)
        args = [
            "clone",
            "--depth=20",
            "--filter=blob:none",
            "--no-tags",
            "--single-branch",
        ]
        if clean_ref is not None:
            args.append(f"--branch={clean_ref}")
        args.extend(["--", clone_url, str(clone_dir)])
        try:
            await asyncio.to_thread(
                _run_git,
                args,
                checkout_resolved=clone_dir,
                cwd=clone_dir.parent,
                timeout=float(timeout_seconds),
                secrets=secrets,
            )
        except GitCommandError as exc:
            raise _shallow_clone_error(display_url, exc, secrets) from exc
        except RepositoryError as exc:
            detail = _sanitize_git_text(str(exc), secrets)
            raise ShallowCloneError(
                f"git clone could not be started for {display_url}: {detail}",
                repo_url=display_url,
                stderr=detail,
            ) from exc
        if not await asyncio.to_thread((clone_dir / ".git").exists):
            raise ShallowCloneError(
                f"git clone did not produce a git checkout for {display_url}",
                repo_url=display_url,
            )
        yield clone_dir
    finally:
        await asyncio.to_thread(_remove_tree, clone_dir)


@asynccontextmanager
async def ephemeral_apply_checkout(
    repo_url: str,
    *,
    token: str,
    ref: str | None = None,
    commit: str | None = None,
    timeout_seconds: float = DEFAULT_CLONE_TIMEOUT_SECONDS,
) -> AsyncIterator[Path]:
    """Create a fresh short-lived shallow clone on demand for approval delivery.

    Used by the API-level ``apply-fix`` approval gate when the API container has
    no local checkout (the worker's clone lives on a separate filesystem). The
    installation token is supplied through a per-command ``GIT_CONFIG_*`` HTTP
    extraHeader environment variable, never embedded in the remote URL or
    written to ``.git/config``. The ``tempfile.TemporaryDirectory`` checkout is
    unconditionally removed in ``finally`` even when cloning or the caller's
    body raises.
    """

    url = (repo_url or "").strip()
    if not url or any(ch.isspace() for ch in url) or url.startswith("-"):
        raise RepositoryError("repo_url must be a non-empty URL/path without whitespace")
    if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")
    clean_token = token.strip() if isinstance(token, str) else ""
    if not clean_token:
        raise RepositoryError("clone token is required")
    clean_ref = validate_git_ref(ref) if ref is not None else None
    clean_commit: str | None = None
    if commit is not None:
        candidate_commit = str(commit).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40,64}", candidate_commit):
            raise RepositoryError("commit must be a full hexadecimal commit SHA")
        clean_commit = candidate_commit
    parsed_url = urlsplit(url)
    if parsed_url.scheme.lower() in {"http", "https"} and "@" in parsed_url.netloc:
        raise RepositoryError("repo_url must not contain embedded credentials")
    secrets: list[str] = list(_secret_variants(clean_token))
    display_url = _sanitize_url(url, secrets)
    extra_env: dict[str, str] | None = None
    if parsed_url.scheme.lower() in {"http", "https"}:
        if not parsed_url.netloc:
            raise RepositoryError("repo_url is missing a host")
        encoded = base64.b64encode(f"x-access-token:{clean_token}".encode()).decode("ascii")
        header = f"Authorization: Basic {encoded}"
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}/"
        extra_env = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"http.{base_url}.extraheader",
            "GIT_CONFIG_VALUE_0": header,
        }
        secrets.extend([encoded, header])

    def git_failure(operation: str, exc: GitCommandError) -> ShallowCloneError:
        stderr = _sanitize_git_text(exc.stderr, secrets)
        stdout = _sanitize_git_text(exc.stdout, secrets)
        detail = stderr.strip() or stdout.strip()
        message = f"git {operation} failed (exit {exc.returncode}) for {display_url}"
        if detail:
            message += f": {detail[:MAX_GIT_ERROR_CHARS]}"
        return ShallowCloneError(
            message,
            repo_url=display_url,
            returncode=exc.returncode,
            stdout=stdout,
            stderr=stderr,
        )

    tmp_dir = tempfile.TemporaryDirectory(prefix="sentinelos-apply-")
    checkout_dir = Path(tmp_dir.name).resolve()  # noqa: ASYNC240
    try:
        args = [
            "clone",
            "--depth=20",
            "--filter=blob:none",
            "--no-tags",
            "--single-branch",
        ]
        if clean_ref is not None:
            args.append(f"--branch={clean_ref}")
        args.extend(["--", url, str(checkout_dir)])
        try:
            await asyncio.to_thread(
                _run_git,
                args,
                checkout_resolved=checkout_dir,
                cwd=checkout_dir.parent,
                timeout=float(timeout_seconds),
                secrets=secrets,
                extra_env=extra_env,
            )
        except GitCommandError as exc:
            raise git_failure("clone", exc) from exc
        except RepositoryError as exc:
            detail = _sanitize_git_text(str(exc), secrets)
            raise ShallowCloneError(
                f"git clone could not be started for {display_url}: {detail}",
                repo_url=display_url,
                stderr=detail,
            ) from exc
        if not await asyncio.to_thread((checkout_dir / ".git").exists):
            raise ShallowCloneError(
                f"git clone did not produce a git checkout for {display_url}",
                repo_url=display_url,
            )
        if clean_commit is not None:
            try:
                present = await asyncio.to_thread(
                    _run_git,
                    ["cat-file", "-e", f"{clean_commit}^{{commit}}"],
                    checkout_resolved=checkout_dir,
                    timeout=float(timeout_seconds),
                    secrets=secrets,
                )
                del present
            except GitCommandError:
                try:
                    await asyncio.to_thread(
                        _run_git,
                        [
                            "fetch",
                            "--depth=20",
                            "--filter=blob:none",
                            "origin",
                            clean_commit,
                        ],
                        checkout_resolved=checkout_dir,
                        timeout=float(timeout_seconds),
                        secrets=secrets,
                        extra_env=extra_env,
                    )
                except GitCommandError as exc:
                    raise git_failure("fetch", exc) from exc
            try:
                await asyncio.to_thread(
                    _run_git,
                    ["checkout", "--detach", clean_commit],
                    checkout_resolved=checkout_dir,
                    timeout=float(timeout_seconds),
                    secrets=secrets,
                    extra_env=extra_env,
                )
            except GitCommandError as exc:
                raise git_failure("checkout", exc) from exc
        yield checkout_dir
    finally:
        await asyncio.to_thread(_remove_tree, checkout_dir)
        with contextlib.suppress(Exception):
            tmp_dir.cleanup()
