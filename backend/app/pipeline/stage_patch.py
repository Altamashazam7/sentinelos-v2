"""Pipeline stage 3: minimal patch generation with hard pre-sandbox guardrails.

This module has two responsibilities:

1. :func:`generate_patch` makes one structured ``llm_router.complete_json`` call
   returning a :class:`PatchProposal` (minimal unified diff + regression test).
2. :func:`validate_patch_proposal` enforces every guardrail **before** any sandbox
   is booted: checkout containment, forbidden paths (``.github/``, ``.env*``,
   private keys/secrets, lockfiles), diff size caps, unified-diff hunk syntax,
   and deterministic SHA-256 hashes of the exact diff and test that will later be
   approval-gated.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from uuid import UUID

from app.models import Organization
from app.pipeline.stage_ingest import EvidenceBundle
from app.schemas import PatchProposal, RootCauseHypothesis
from app.security import scrub_text
from app.services.llm_router import LLMResult, LLMRouter
from app.services.repository import (
    RepositoryError,
    RepositoryPathError,
    _normalize_relative_path,
    read_file_snippet,
    resolve_checkout_path,
)

PATCH_TASK = "patch"
MAX_DIFF_FILES_DEFAULT = 3
MAX_DIFF_LINES_DEFAULT = 200
MAX_SOURCE_CONTEXT_CHARS = 6000
MAX_SOURCE_FILE_CHARS = 1600
MAX_SOURCE_FILES = 4
MAX_PREVIOUS_FAILURE_CHARS = 6000

# Files/directories that a generated patch may never touch.
FORBIDDEN_PATH_SEGMENTS: frozenset[str] = frozenset({".github", ".git"})
FORBIDDEN_LOCKFILES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "poetry.lock",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
    }
)
FORBIDDEN_ENV_PREFIX = ".env"
FORBIDDEN_PRIVATE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "credentials.json",
        "credentials.yaml",
        "credentials.yml",
    }
)
FORBIDDEN_PRIVATE_KEY_SUFFIXES: tuple[str, ...] = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".ppk",
)

# Content rules: private key blocks and well-known credential token formats.
_PRIVATE_KEY_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-(?:proj-|svcacct-|admin-|ant-)?[A-Za-z0-9_-]{20,}"
    r"|AKIA[A-Z0-9]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|sb_secret_[A-Za-z0-9_-]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r")\b"
)

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@(?P<trailing>(?: .*)?)$"
)

INVALID_DIFF_FAILURE_PREFIX = "invalid unified diff:"
_DIFF_META_PREFIXES: tuple[str, ...] = (
    "index ",
    "new file mode ",
    "deleted file mode ",
    "old mode ",
    "new mode ",
    "similarity index ",
    "dissimilarity index ",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
)


# ===========================================================================
# Typed errors and result models
# ===========================================================================
class DiffSyntaxError(ValueError):
    """The generated diff is not a valid unified diff."""


@dataclass(frozen=True, slots=True)
class ParsedFileDiff:
    """One file section of a unified diff."""

    old_path: str | None
    new_path: str | None
    added_lines: tuple[str, ...]
    removed_lines: tuple[str, ...]

    @property
    def path(self) -> str:
        path = self.new_path or self.old_path
        if path is None:  # pragma: no cover - parser rejects this state
            raise DiffSyntaxError("file section does not identify a path")
        return path

    @property
    def is_new_file(self) -> bool:
        return self.old_path is None and self.new_path is not None

    @property
    def is_deleted_file(self) -> bool:
        return self.new_path is None and self.old_path is not None


@dataclass(frozen=True, slots=True)
class ParsedUnifiedDiff:
    files: tuple[ParsedFileDiff, ...]
    lines_changed: int
    normalized_diff: str = ""

    @property
    def paths(self) -> tuple[str, ...]:
        unique: list[str] = []
        for file_diff in self.files:
            if file_diff.path not in unique:
                unique.append(file_diff.path)
        return tuple(unique)


@dataclass(frozen=True, slots=True)
class ValidatedPatch:
    """A guardrail-passing patch ready for sandbox validation."""

    unified_diff: str
    regression_test_path: str
    regression_test_code: str
    target_files: tuple[str, ...]
    files_changed: int
    lines_changed: int
    diff_sha256: str
    test_sha256: str
    explanation: str = ""


@dataclass(frozen=True, slots=True)
class PatchValidationFailure:
    """Structured record of why a proposal was blocked before sandboxing."""

    reason: str
    unified_diff: str
    regression_test_path: str
    regression_test_code: str
    target_files: tuple[str, ...]
    files_changed: int
    lines_changed: int
    diff_sha256: str
    test_sha256: str


class PatchGuardrailError(ValueError):
    """Raised when a patch proposal violates any pre-sandbox guardrail."""

    def __init__(self, failure: PatchValidationFailure) -> None:
        self.failure = failure
        super().__init__(failure.reason)


@dataclass(frozen=True, slots=True)
class PatchGenerationResult:
    """Outcome of the patch-generation LLM call and guardrail validation."""

    llm: LLMResult[PatchProposal]
    patch: ValidatedPatch | None = None
    failure: PatchValidationFailure | None = None
    attempts_feedback_used: str | None = field(default=None)

    @property
    def ok(self) -> bool:
        return self.patch is not None and self.failure is None


# ===========================================================================
# Unified diff parser
# ===========================================================================
def normalize_patch_text(text: str) -> str:
    """Normalize line endings and guarantee a single trailing newline."""

    if not isinstance(text, str):
        raise TypeError("patch text must be a string")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = normalized.rstrip("\n")
    return normalized + "\n"


def sha256_text(text: str) -> str:
    """Deterministic SHA-256 hex digest of normalized UTF-8 patch text."""

    return hashlib.sha256(normalize_patch_text(text).encode("utf-8")).hexdigest()


def _normalize_diff_path(raw: str) -> str:
    text = raw.strip()
    if not text:
        raise DiffSyntaxError("diff path is empty")
    if "\x00" in text or any(ord(ch) < 32 for ch in text):
        raise DiffSyntaxError("diff path contains control characters")
    if text.startswith('"') or text.endswith('"'):
        raise DiffSyntaxError("quoted diff paths are not supported")
    normalized = text.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        raise DiffSyntaxError("absolute diff paths are not allowed")
    windows = PureWindowsPath(normalized)
    if windows.drive or windows.root:
        raise DiffSyntaxError("absolute diff paths are not allowed")
    segments = [segment for segment in normalized.split("/") if segment not in ("", ".")]
    if not segments:
        raise DiffSyntaxError("diff path is empty")
    if any(segment == ".." for segment in segments):
        raise DiffSyntaxError("diff path traversal ('..') is not allowed")
    if any(segment == ".git" for segment in segments):
        raise DiffSyntaxError("diff path may not touch .git internals")
    return "/".join(segments)


def _parse_diff_path(raw: str, prefix: str) -> str | None:
    # Git diffs occasionally append a tab + timestamp after the path.
    text = raw.split("\t", 1)[0].strip()
    if not text:
        raise DiffSyntaxError("diff header path is empty")
    if text == "/dev/null":
        return None
    if text.startswith(prefix):
        text = text[len(prefix) :]
    return _normalize_diff_path(text)


class _FileSection:
    __slots__ = (
        "added_lines",
        "has_new",
        "has_old",
        "hunk_header_index",
        "hunk_new_actual",
        "hunk_new_start",
        "hunk_old_actual",
        "hunk_old_start",
        "hunk_trailing",
        "hunks",
        "in_hunk",
        "new_path",
        "new_remaining",
        "old_path",
        "old_remaining",
        "overrun",
        "removed_lines",
    )

    def __init__(self) -> None:
        self.old_path: str | None = None
        self.new_path: str | None = None
        self.has_old = False
        self.has_new = False
        self.hunks = 0
        self.in_hunk = False
        self.old_remaining = 0
        self.new_remaining = 0
        self.added_lines: list[str] = []
        self.removed_lines: list[str] = []
        self.hunk_header_index = -1
        self.hunk_old_start = 0
        self.hunk_new_start = 0
        self.hunk_old_actual = 0
        self.hunk_new_actual = 0
        self.hunk_trailing = ""
        self.overrun = False


def _render_hunk_header(
    *,
    old_start: int,
    old_count: int,
    new_start: int,
    new_count: int,
    trailing: str,
) -> str:
    return f"@@ -{old_start},{old_count} +{new_start},{new_count} @@{trailing}"


def _is_hunk_body_line(line: str) -> bool:
    return (
        line.startswith(" ")
        or line.startswith("+")
        or line.startswith("-")
        or line.startswith("\\ No newline at end of file")
    )


def _next_hunk_header_index(lines: list[str], start: int) -> int | None:
    """Return the next valid ``@@`` boundary index before any file-section boundary."""

    index = start
    while index < len(lines):
        line = lines[index]
        if line.startswith("@@"):
            return index if _HUNK_HEADER_RE.match(line) is not None else None
        if line.startswith("diff --git ") or line.startswith("+++ "):
            return None
        if (
            line.startswith("--- ")
            and index + 1 < len(lines)
            and lines[index + 1].startswith("+++ ")
        ):
            return None
        if line != "" and not _is_hunk_body_line(line):
            return None
        index += 1
    return None


def parse_unified_diff(diff: str) -> ParsedUnifiedDiff:
    """Parse and strictly validate a unified diff.

    Supports multi-file ``git diff`` output as well as plain unified diffs with
    ``---``/``+++`` headers and one or more ``@@`` hunks. Binary patches, missing
    headers, malformed hunk headers and hunk line-count mismatches raise
    :class:`DiffSyntaxError`.
    """

    if not isinstance(diff, str) or not diff.strip():
        raise DiffSyntaxError("diff is empty")
    text = diff.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()

    sections: list[_FileSection] = []
    current: _FileSection | None = None

    def fail(message: str) -> DiffSyntaxError:
        return DiffSyntaxError(message)

    def finalize_section() -> None:
        nonlocal current
        if current is None:
            return
        if not current.has_old or not current.has_new:
            raise fail("file section is missing ---/+++ headers")
        if current.hunks < 1:
            raise fail("file section has no @@ hunk header")
        if current.old_remaining != 0 or current.new_remaining != 0:
            raise fail("hunk line counts do not match the declared header")
        if current.old_path is None and current.new_path is None:
            raise fail("file section does not identify a path")
        sections.append(current)
        current = None

    index = 0
    while index < len(lines):
        line = lines[index]

        # Inside a hunk body while declared counts remain (or absorbing overrun lines).
        if current is not None and current.in_hunk:
            if current.old_remaining == 0 and current.new_remaining == 0 and not current.overrun:
                current.in_hunk = False
            elif line.startswith("@@"):
                # A new hunk header appeared before the previous header's declared
                # counts were satisfied (or while absorbing extra body lines). Treat
                # the new @@ as the structural boundary and rewrite the previous
                # header with the exact counts observed in its body lines.
                if _HUNK_HEADER_RE.match(line) is None:
                    raise fail("invalid hunk header syntax")
                if current.hunk_old_actual == 0 and current.hunk_new_actual == 0:
                    raise fail("hunk body has no lines")
                lines[current.hunk_header_index] = _render_hunk_header(
                    old_start=current.hunk_old_start,
                    old_count=current.hunk_old_actual,
                    new_start=current.hunk_new_start,
                    new_count=current.hunk_new_actual,
                    trailing=current.hunk_trailing,
                )
                current.in_hunk = False
                current.overrun = False
                current.old_remaining = 0
                current.new_remaining = 0
                continue
            else:
                if line.startswith("\\ No newline at end of file"):
                    index += 1
                    continue
                tag = line[:1]
                if tag == " " or line == "":
                    current.hunk_old_actual += 1
                    current.hunk_new_actual += 1
                    if not current.overrun:
                        current.old_remaining -= 1
                        current.new_remaining -= 1
                elif tag == "-":
                    current.hunk_old_actual += 1
                    if not current.overrun:
                        current.old_remaining -= 1
                    current.removed_lines.append(line[1:])
                elif tag == "+":
                    current.hunk_new_actual += 1
                    if not current.overrun:
                        current.new_remaining -= 1
                    current.added_lines.append(line[1:])
                else:
                    raise fail(f"invalid hunk line prefix: {line[:40]!r}")
                if not current.overrun and (current.old_remaining < 0 or current.new_remaining < 0):
                    raise fail("hunk body exceeds declared line counts")
                index += 1
                continue

        if line.startswith("diff --git "):
            finalize_section()
            current = _FileSection()
            index += 1
            continue

        if line.startswith("--- "):
            if current is not None and (current.has_old or current.has_new):
                finalize_section()
            if current is None:
                current = _FileSection()
            if current.has_old:
                raise fail("duplicate --- header in file section")
            current.old_path = _parse_diff_path(line[4:], "a/")
            current.has_old = True
            index += 1
            continue

        if line.startswith("+++ "):
            if current is None or not current.has_old:
                raise fail("+++ header without a preceding --- header")
            if current.has_new:
                raise fail("duplicate +++ header in file section")
            current.new_path = _parse_diff_path(line[4:], "b/")
            current.has_new = True
            index += 1
            continue

        if line.startswith("@@"):
            if current is None or not current.has_old or not current.has_new:
                raise fail("hunk header without ---/+++ headers")
            match = _HUNK_HEADER_RE.match(line)
            if match is None:
                raise fail("invalid hunk header syntax")
            old_start = int(match.group("old_start"))
            old_count = int(match.group("old_count") or 1)
            new_start = int(match.group("new_start"))
            new_count = int(match.group("new_count") or 1)
            current.hunks += 1
            current.old_remaining = old_count
            current.new_remaining = new_count
            current.hunk_header_index = index
            current.hunk_old_start = old_start
            current.hunk_new_start = new_start
            current.hunk_old_actual = 0
            current.hunk_new_actual = 0
            current.hunk_trailing = match.group("trailing") or ""
            current.overrun = False
            current.in_hunk = True
            if old_count == 0 and new_count == 0:
                current.in_hunk = False
            index += 1
            continue

        if line.startswith("\\ No newline at end of file"):
            raise fail("no-newline marker outside a hunk")

        if line.startswith(("Binary files ", "GIT binary patch")):
            raise fail("binary diffs are not allowed")

        if any(line.startswith(prefix) for prefix in _DIFF_META_PREFIXES):
            if current is None:
                current = _FileSection()
            index += 1
            continue

        # A completed hunk's body may contain more lines than its header declared.
        # Only absorb them when a following valid ``@@`` header proves the boundary
        # within the same file section; the header is then rewritten with exact counts.
        if (
            current is not None
            and not current.in_hunk
            and current.hunks >= 1
            and _is_hunk_body_line(line)
            and _next_hunk_header_index(lines, index + 1) is not None
        ):
            current.in_hunk = True
            current.overrun = True
            continue

        if not line.strip():
            index += 1
            continue

        raise fail(f"unexpected line in diff: {line[:60]!r}")

    finalize_section()
    if not sections:
        raise fail("diff contains no file sections")

    lines_changed = 0
    for section in sections:
        lines_changed += len(section.added_lines) + len(section.removed_lines)
    if lines_changed == 0:
        raise fail("diff contains no added or removed lines")

    return ParsedUnifiedDiff(
        files=tuple(
            ParsedFileDiff(
                old_path=section.old_path,
                new_path=section.new_path,
                added_lines=tuple(section.added_lines),
                removed_lines=tuple(section.removed_lines),
            )
            for section in sections
        ),
        lines_changed=lines_changed,
        normalized_diff="\n".join(lines) + "\n",
    )


# ===========================================================================
# Guardrail helpers
# ===========================================================================
def forbidden_path_reason(path: str) -> str | None:
    """Return a human-readable reason when ``path`` is forbidden, else ``None``."""

    normalized = path.replace("\\", "/").strip()
    segments = [segment for segment in normalized.split("/") if segment not in ("", ".")]
    if not segments:
        return "path is empty"
    lowered_segments = [segment.lower() for segment in segments]
    if any(segment in FORBIDDEN_PATH_SEGMENTS for segment in lowered_segments):
        return "diffs may not touch .github/ or .git/"
    basename = lowered_segments[-1]
    if basename in FORBIDDEN_LOCKFILES:
        return f"lockfile '{basename}' may not be modified"
    if basename.startswith(FORBIDDEN_ENV_PREFIX):
        return ".env* files may not be modified"
    if basename in FORBIDDEN_PRIVATE_KEY_NAMES or basename.endswith(FORBIDDEN_PRIVATE_KEY_SUFFIXES):
        return "private key/credential files may not be modified"
    return None


def contains_secret_material(text: str) -> bool:
    """Detect private key blocks and known credential token formats."""

    if not text:
        return False
    return bool(_PRIVATE_KEY_BLOCK_RE.search(text) or _SECRET_TOKEN_RE.search(text))


def _is_under_tests(path: str) -> bool:
    segments = [segment for segment in path.split("/") if segment]
    return bool(segments) and segments[0] == "tests" and len(segments) >= 2


def _safe_relative(path: str) -> str:
    return _normalize_relative_path(path)


def _normalize_declared_targets(targets: Sequence[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for target in targets:
        cleaned = _safe_relative(target)
        if cleaned not in normalized:
            normalized.append(cleaned)
    if not normalized:
        raise RepositoryPathError("target_files must not be empty")
    return tuple(normalized)


def _check_checkout_file(
    checkout_resolved: Path,
    relative_path: str,
) -> None:
    """Ensure ``relative_path`` lives inside the checkout (or is a new test file)."""

    try:
        resolved = checkout_resolved.joinpath(*relative_path.split("/")).resolve()
    except OSError as exc:
        raise RepositoryPathError("path could not be resolved inside checkout") from exc
    if not resolved.is_relative_to(checkout_resolved) or resolved == checkout_resolved:
        raise RepositoryPathError("path resolves outside the repository checkout")
    if resolved.exists():
        if not resolved.is_file():
            raise RepositoryPathError("path is not a regular file")
        return
    if not _is_under_tests(relative_path):
        raise RepositoryPathError("new files are only allowed as regression tests under tests/")


# ===========================================================================
# Validation
# ===========================================================================
def validate_patch_proposal(
    proposal: PatchProposal,
    checkout: str | Path,
    *,
    repository_root: str | Path | None = None,
    max_diff_files: int = MAX_DIFF_FILES_DEFAULT,
    max_diff_lines: int = MAX_DIFF_LINES_DEFAULT,
) -> ValidatedPatch:
    """Enforce every pre-sandbox guardrail on ``proposal``.

    Raises:
        PatchGuardrailError: with a structured :class:`PatchValidationFailure`.
    """

    if (
        not isinstance(max_diff_files, int)
        or isinstance(max_diff_files, bool)
        or max_diff_files < 1
    ):
        raise ValueError("max_diff_files must be a positive integer")
    if (
        not isinstance(max_diff_lines, int)
        or isinstance(max_diff_lines, bool)
        or max_diff_lines < 1
    ):
        raise ValueError("max_diff_lines must be a positive integer")

    diff_text = normalize_patch_text(proposal.unified_diff)
    test_text = normalize_patch_text(proposal.regression_test_code)
    diff_sha = sha256_text(diff_text)
    test_sha = sha256_text(test_text)
    declared: tuple[str, ...] = tuple(proposal.target_files)

    def block(
        reason: str,
        *,
        target_files: tuple[str, ...] = declared,
        files_changed: int = 0,
        lines_changed: int = 0,
        test_path: str | None = None,
    ) -> None:
        failure = PatchValidationFailure(
            reason=scrub_text(reason)[:1000],
            unified_diff=diff_text,
            regression_test_path=test_path
            if test_path is not None
            else proposal.regression_test_path,
            regression_test_code=test_text,
            target_files=target_files,
            files_changed=files_changed,
            lines_changed=lines_changed,
            diff_sha256=diff_sha,
            test_sha256=test_sha,
        )
        raise PatchGuardrailError(failure)

    # 1. Regression test path must be a safe repo-relative path.
    try:
        test_path = _safe_relative(proposal.regression_test_path)
    except RepositoryPathError as exc:
        block(f"invalid regression_test_path: {exc}")
    forbidden_test = forbidden_path_reason(test_path)
    if forbidden_test is not None:
        block(f"regression test path rejected: {forbidden_test}", test_path=test_path)

    # 2. Strict unified diff syntax (multi-hunk count mismatches are recounted
    #    safely by the parser; malformed syntax still blocks).
    try:
        parsed = parse_unified_diff(diff_text)
    except DiffSyntaxError as exc:
        block(f"{INVALID_DIFF_FAILURE_PREFIX} {exc}", test_path=test_path)

    if parsed.normalized_diff and parsed.normalized_diff != diff_text:
        diff_text = parsed.normalized_diff
        diff_sha = sha256_text(diff_text)

    parsed_paths = parsed.paths
    files_changed = len(parsed_paths)
    lines_changed = parsed.lines_changed
    try:
        normalized_declared = _normalize_declared_targets(proposal.target_files)
    except RepositoryPathError as exc:
        block(
            f"invalid target_files: {exc}",
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )

    # 3. Forbidden paths (pure path policy).
    for path in parsed_paths:
        reason = forbidden_path_reason(path)
        if reason is not None:
            block(
                f"forbidden target file '{path}': {reason}",
                target_files=normalized_declared,
                files_changed=files_changed,
                lines_changed=lines_changed,
                test_path=test_path,
            )

    # 4. Diff size caps.
    if files_changed > max_diff_files:
        block(
            f"patch touches {files_changed} files (max {max_diff_files})",
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )
    if lines_changed > max_diff_lines:
        block(
            f"patch changes {lines_changed} lines (max {max_diff_lines})",
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )

    # 5. No private keys or credential material in added lines/test code.
    for file_diff in parsed.files:
        for added in file_diff.added_lines:
            if contains_secret_material(added):
                block(
                    f"patch adds secret or private key material in '{file_diff.path}'",
                    target_files=normalized_declared,
                    files_changed=files_changed,
                    lines_changed=lines_changed,
                    test_path=test_path,
                )
    if contains_secret_material(test_text):
        block(
            "regression test contains secret or private key material",
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )

    # 6. Declared target_files must not hide extra touched files. A model may
    #    legitimately list the separate regression test file even though its
    #    contents are carried in regression_test_code rather than unified_diff;
    #    the test path already passed strict normalization and policy checks above.
    parsed_set = set(parsed_paths)
    declared_set = set(normalized_declared)
    missing_from_diff = declared_set - parsed_set
    missing_from_diff.discard(test_path)
    if missing_from_diff:
        hidden = sorted(missing_from_diff)
        block(
            f"target_files lists paths not present in diff: {', '.join(hidden)}",
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )
    undeclared = parsed_set - declared_set - {test_path}
    if undeclared:
        block(
            "diff touches undeclared files: " + ", ".join(sorted(undeclared)),
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )

    # 7. Checkout containment (symlink-safe) for every diff target and the test.
    try:
        checkout_resolved = resolve_checkout_path(checkout, repository_root)
    except RepositoryError as exc:
        block(
            f"checkout unavailable: {exc}",
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )
    for path in parsed_paths:
        try:
            _check_checkout_file(checkout_resolved, path)
        except RepositoryPathError as exc:
            block(
                f"target file '{path}' rejected: {exc}",
                target_files=normalized_declared,
                files_changed=files_changed,
                lines_changed=lines_changed,
                test_path=test_path,
            )
    try:
        _check_checkout_file(checkout_resolved, test_path)
    except RepositoryPathError as exc:
        block(
            f"regression test path '{test_path}' rejected: {exc}",
            target_files=normalized_declared,
            files_changed=files_changed,
            lines_changed=lines_changed,
            test_path=test_path,
        )

    return ValidatedPatch(
        unified_diff=diff_text,
        regression_test_path=test_path,
        regression_test_code=test_text,
        target_files=normalized_declared,
        files_changed=files_changed,
        lines_changed=lines_changed,
        diff_sha256=diff_sha,
        test_sha256=test_sha,
        explanation=scrub_text(proposal.explanation or "").strip(),
    )


# ===========================================================================
# Source context and prompt rendering
# ===========================================================================
def collect_source_context(
    checkout: str | Path | None,
    *,
    paths: Sequence[str] = (),
    repository_root: str | Path | None = None,
    max_files: int = MAX_SOURCE_FILES,
    max_chars_per_file: int = MAX_SOURCE_FILE_CHARS,
    max_total_chars: int = MAX_SOURCE_CONTEXT_CHARS,
) -> str:
    """Read bounded read-only excerpts of candidate files for patch generation."""

    if checkout is None:
        return ""
    chunks: list[str] = []
    total = 0
    seen: set[str] = set()
    for raw_path in paths:
        if len(seen) >= max_files or total >= max_total_chars:
            break
        try:
            normalized = _safe_relative(raw_path)
        except RepositoryPathError:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        try:
            snippet = read_file_snippet(
                checkout,
                normalized,
                start_line=1,
                end_line=120,
                max_chars=max_chars_per_file,
                repository_root=repository_root,
            )
        except (RepositoryError, FileNotFoundError, OSError):
            continue
        if not snippet.strip():
            continue
        rendered = f"--- {normalized} ---\n{scrub_text(snippet)}"
        remaining = max_total_chars - total
        if len(rendered) > remaining:
            rendered = rendered[: max(0, remaining)]
        if rendered:
            chunks.append(rendered)
            total += len(rendered)
    return "\n\n".join(chunks)


def is_invalid_diff_failure(failure: PatchValidationFailure) -> bool:
    """True when a proposal was blocked specifically for unified-diff syntax."""

    return failure.reason.startswith(INVALID_DIFF_FAILURE_PREFIX)


def build_invalid_diff_retry_feedback(reason: str) -> str:
    """Explicit retry instruction carrying the exact parser error back to the model."""

    return (
        "Previous patch attempt was rejected during unified diff syntax validation.\n"
        f"Exact parser error: {scrub_text(reason)}\n"
        "Fix the unified diff and return the complete JSON patch. Count every context "
        "(' '), removal ('-'), and addition ('+') line inside each hunk body, and make "
        "every @@ -old_start,old_count +new_start,new_count @@ header match those exact "
        "counts. Every context (unchanged) line inside a hunk body MUST begin with a "
        "single leading space (' '); never drop that leading space or indent context "
        "lines with anything else. Keep target_files to paths actually modified by "
        "unified_diff; do not put regression_test_path in target_files unless "
        "unified_diff also modifies it. Do not omit lines, submit an invalid diff, or "
        "bypass guardrails."
    )


PATCH_SYSTEM_PROMPT = """You are SentinelOS, a principal engineer producing the smallest safe fix.
You receive the incident evidence bundle, the root-cause diagnosis, read-only source
excerpts and (on retries) the exact sandbox failure stderr.

Return ONLY a single JSON object with these exact keys and no others:
- "unified_diff": a valid unified diff fixing the root cause (use `--- a/path` and
  `+++ b/path` headers and `@@ -old_start,old_count +new_start,new_count @@` hunks)
- "target_files": list of repo-relative POSIX paths modified by the diff
  (do not list regression_test_path unless unified_diff also modifies it)
- "regression_test_path": repo-relative path for the regression test under tests/
- "regression_test_code": complete focused regression test source code
- "explanation": short explanation of the change (may be empty)

Hard guardrails (violations block the incident before sandboxing):
- Only modify files that already exist inside the repository, or create new test
  files under `tests/`.
- Never touch `.github/`, `.git/`, `.env*`, private keys/credentials, or lockfiles
  (uv.lock, package-lock.json, poetry.lock, yarn.lock, pnpm-lock.yaml, go.sum).
- Keep the change minimal: respect the configured max files and max changed lines.
- Never embed credentials, API keys or private keys.
- Hunk body lines must each start with exactly one prefix character: a single
  leading space (' ') for context (unchanged) lines, '-' for removal lines, and
  '+' for addition lines. Never strip the leading space from context lines.
- Hunk headers must exactly match the hunk line counts: for each @@ header count
  every context (' '), removal ('-'), and addition ('+') line in that hunk body.
- Do not include markdown fences, commentary or extra keys."""


def build_patch_user_prompt(
    *,
    evidence: EvidenceBundle,
    diagnosis: RootCauseHypothesis,
    attempt_number: int,
    max_diff_files: int,
    max_diff_lines: int,
    source_context: str = "",
    previous_failure: str | None = None,
) -> str:
    """Build the scrubbed user prompt for patch generation (or retry)."""

    parts = [
        f"Patch generation attempt {attempt_number}.",
        f"Limits: max_diff_files={max_diff_files}, max_diff_lines={max_diff_lines}.",
        "",
        "Incident evidence bundle (JSON):",
        evidence.compact_json(),
        "",
        "Root-cause diagnosis (JSON):",
        json.dumps(diagnosis.model_dump(), ensure_ascii=False, separators=(",", ":")),
    ]
    if source_context.strip():
        parts.extend(["", "Read-only source excerpts:", source_context])
    if previous_failure and previous_failure.strip():
        bounded = previous_failure[:MAX_PREVIOUS_FAILURE_CHARS]
        parts.extend(
            [
                "",
                "Previous patch attempt failed with the following exact error/feedback.",
                "Address the exact failure; do not bypass guardrails or weaken the regression test.",
                "--- BEGIN PREVIOUS FAILURE ---",
                bounded,
                "--- END PREVIOUS FAILURE ---",
            ]
        )
    parts.extend(["", "Return the PatchProposal JSON object now."])
    return "\n".join(parts)


async def generate_patch(
    *,
    evidence: EvidenceBundle,
    diagnosis: RootCauseHypothesis,
    checkout: str | Path,
    org: Organization,
    incident_id: UUID | None = None,
    router: LLMRouter | None = None,
    attempt_number: int = 1,
    max_diff_files: int = MAX_DIFF_FILES_DEFAULT,
    max_diff_lines: int = MAX_DIFF_LINES_DEFAULT,
    source_context: str = "",
    previous_failure: str | None = None,
    repository_root: str | Path | None = None,
) -> PatchGenerationResult:
    """Generate a patch via one LLM call and validate guardrails before sandboxing."""

    if attempt_number < 1:
        raise ValueError("attempt_number must be >= 1")
    if max_diff_files < 1 or max_diff_lines < 1:
        raise ValueError("diff limits must be positive")
    active_router = router if router is not None else LLMRouter()
    user_prompt = build_patch_user_prompt(
        evidence=evidence,
        diagnosis=diagnosis,
        attempt_number=attempt_number,
        max_diff_files=max_diff_files,
        max_diff_lines=max_diff_lines,
        source_context=source_context,
        previous_failure=previous_failure,
    )
    llm_result = await active_router.complete_json(
        PATCH_TASK,
        PATCH_SYSTEM_PROMPT,
        user_prompt,
        PatchProposal,
        org,
        incident_id,
    )
    try:
        validated = validate_patch_proposal(
            llm_result.data,
            checkout,
            repository_root=repository_root,
            max_diff_files=max_diff_files,
            max_diff_lines=max_diff_lines,
        )
    except PatchGuardrailError as exc:
        return PatchGenerationResult(
            llm=llm_result,
            patch=None,
            failure=exc.failure,
            attempts_feedback_used=previous_failure,
        )
    return PatchGenerationResult(
        llm=llm_result,
        patch=validated,
        failure=None,
        attempts_feedback_used=previous_failure,
    )
