"""Pure-code evidence extraction for pipeline stage 1 (zero LLM calls).

This module turns raw incident inputs (logs, stack traces, diffs, optional
webhook payload, optional checkout contents) into a compact, scrubbed,
token-budgeted :class:`EvidenceBundle`. Nothing here imports or calls LiteLLM or
any network client.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.security import is_sensitive_key, scrub_text
from app.services.repository import (
    SYMBOL_SNIPPET_MAX_CHARS,
    CommitInfo,
    GitCommandError,
    find_related_files,
    find_symbol_definitions,
    get_dependency_manifest,
    get_recent_commits,
    resolve_checkout_path,
)

# ===========================================================================
# Budgets and limits
# ===========================================================================
CHARS_PER_TOKEN = 4
MIN_TOKEN_BUDGET = 32
DEFAULT_TOKEN_BUDGET = 2400
TRUNCATION_MARKER = "\n...[truncated]"

DEFAULT_MAX_STACK_FRAMES = 12
DEFAULT_MAX_FAILING_TESTS = 25
DEFAULT_MAX_RELATED_FILES = 10
DEFAULT_MAX_COMMITS = 8
DEFAULT_MAX_LOGS_CHARS = 12_000
DEFAULT_MAX_DIFF_CHARS = 12_000
DEFAULT_MAX_MANIFEST_CHARS = 4_000
DEFAULT_MAX_ERROR_CHARS = 800
DEFAULT_MAX_ANALYSIS_CHARS = 200_000

# ===========================================================================
# Extraction patterns
# ===========================================================================
_PY_FRAME_RE = re.compile(
    r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<function>.+?)\s*$'
)
_NODE_FRAME_RE = re.compile(
    r"^\s*at\s+(?:(?P<function>.+?)\s+\()?(?P<file>.+?):(?P<line>\d+):(?P<col>\d+)\)?\s*$"
)
_GO_FRAME_RE = re.compile(r"^\s*(?P<file>[^\s:]+\.go):(?P<line>\d+)(?:\s+\+0x[0-9a-fA-F]+)?\s*$")
_GO_FUNC_RE = re.compile(r"^\s*(?P<function>[A-Za-z_][\w./*()-]*)\(")

_PYTEST_FAILED_RE = re.compile(r"^\s*(?:FAILED|ERROR)\s+([^\s]+)")
_UNITTEST_FAILED_RE = re.compile(r"^\s*(?:FAIL|ERROR):\s+([A-Za-z0-9_.]+)\s+\(([^)]+)\)")
_NODE_FAILED_RE = re.compile(r"^\s*[×✕]\s+(.+?)(?:\s+\(\d+(?:\.\d+)?\s*m?s\))?\s*$")
_TAP_FAILED_RE = re.compile(r"^\s*not ok\s+\d+\s*-\s*(.+?)\s*$")
_GO_FAILED_RE = re.compile(r"^\s*--- FAIL:\s+([^\s]+)")

_EXCEPTION_LINE_RE = re.compile(
    r"^(?:[A-Za-z_][\w.]*\.)?(?:[A-Za-z_][\w]*)?"
    r"(?:Error|Exception|Failure|Timeout|Exit|Interrupt)\b(?::|\s|$)"
)
_FAILED_TEST_SKIP_VALUES: frozenset[str] = frozenset({"collecting", "interrupted"})

_PAYLOAD_TEXT_KEYS: frozenset[str] = frozenset(
    {
        "logs",
        "log",
        "message",
        "error",
        "error_message",
        "exception",
        "stack_trace",
        "stacktrace",
        "traceback",
        "output",
        "stderr",
        "stdout",
    }
)


# ===========================================================================
# Data models
# ===========================================================================
class StackFrame(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line: int | None = None
    function: str | None = None


class CommitEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sha: str
    short_sha: str
    author: str
    date: str
    subject: str
    files: list[str] = Field(default_factory=list)


class SymbolDefinitionEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    symbol: str
    kind: str
    file: str
    line: int
    snippet: str

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"


class EvidenceBundle(BaseModel):
    """Compact, scrubbed evidence passed to diagnosis (never raw secrets)."""

    model_config = ConfigDict(extra="forbid")

    title: str
    source: str = "manual"
    error_message: str = ""
    stack_frames: list[StackFrame] = Field(default_factory=list)
    failing_tests: list[str] = Field(default_factory=list)
    recent_commits: list[CommitEvidence] = Field(default_factory=list)
    related_files: list[str] = Field(default_factory=list)
    symbol_definitions: list[SymbolDefinitionEvidence] = Field(default_factory=list)
    dependency_manifests: dict[str, str] = Field(default_factory=dict)
    logs_excerpt: str = ""
    diff_excerpt: str = ""
    truncated: bool = False
    estimated_tokens: int = 0

    def to_compact_dict(self) -> dict[str, Any]:
        """Omit empty/default fields so the prompt payload stays compact."""

        data: dict[str, Any] = {"title": self.title, "source": self.source}
        if self.error_message:
            data["error_message"] = self.error_message
        if self.stack_frames:
            data["stack_frames"] = [
                frame.model_dump(exclude_none=True) for frame in self.stack_frames
            ]
        if self.failing_tests:
            data["failing_tests"] = list(self.failing_tests)
        if self.recent_commits:
            data["recent_commits"] = [
                commit.model_dump(exclude_defaults=True) for commit in self.recent_commits
            ]
        if self.related_files:
            data["related_files"] = list(self.related_files)
        if self.symbol_definitions:
            data["symbol_definitions"] = [
                {
                    "symbol": item.symbol,
                    "kind": item.kind,
                    "file": item.file,
                    "line": item.line,
                    "location": item.location,
                    "snippet": item.snippet,
                }
                for item in self.symbol_definitions
            ]
        if self.dependency_manifests:
            data["dependency_manifests"] = dict(self.dependency_manifests)
        if self.logs_excerpt:
            data["logs_excerpt"] = self.logs_excerpt
        if self.diff_excerpt:
            data["diff_excerpt"] = self.diff_excerpt
        if self.truncated:
            data["truncated"] = True
        data["estimated_tokens"] = self.estimated_tokens
        return data

    def compact_json(self) -> str:
        return json.dumps(
            self.to_compact_dict(), ensure_ascii=False, separators=(",", ":"), sort_keys=False
        )

    def render_text(self) -> str:
        """Human-readable compact rendering for diagnostics/prompt context."""

        lines: list[str] = [
            f"Incident: {self.title}",
            f"Source: {self.source}",
        ]
        if self.error_message:
            lines.append(f"Error: {self.error_message}")
        if self.stack_frames:
            lines.append("Stack frames:")
            for frame in self.stack_frames:
                location = frame.file
                if frame.line is not None:
                    location += f":{frame.line}"
                if frame.function:
                    location += f" in {frame.function}"
                lines.append(f"  - {location}")
        if self.failing_tests:
            lines.append("Failing tests:")
            lines.extend(f"  - {name}" for name in self.failing_tests)
        if self.related_files:
            lines.append("Related files:")
            lines.extend(f"  - {path}" for path in self.related_files)
        if self.symbol_definitions:
            lines.append("Symbol definitions:")
            for item in self.symbol_definitions:
                lines.append(f"  - {item.kind} {item.symbol} at {item.location}: {item.snippet}")
        if self.dependency_manifests:
            lines.append("Dependency manifests:")
            for name, excerpt in self.dependency_manifests.items():
                lines.append(f"  [{name}]")
                lines.append(excerpt)
        if self.recent_commits:
            lines.append("Recent commits:")
            for commit in self.recent_commits:
                suffix = f" [{', '.join(commit.files)}]" if commit.files else ""
                lines.append(
                    f"  - {commit.short_sha} {commit.subject} "
                    f"({commit.author}, {commit.date}){suffix}"
                )
        if self.logs_excerpt:
            lines.append("Logs:")
            lines.append(self.logs_excerpt)
        if self.diff_excerpt:
            lines.append("Diff:")
            lines.append(self.diff_excerpt)
        return "\n".join(lines)


# ===========================================================================
# Token budget helpers
# ===========================================================================
def estimate_tokens(text: str) -> int:
    """Conservative character-based token estimate (4 chars/token)."""

    if not text:
        return 0
    return (len(text) + CHARS_PER_TOKEN - 1) // CHARS_PER_TOKEN


def truncate_text(text: str, max_chars: int) -> str:
    """Trim ``text`` to at most ``max_chars`` characters, marking truncation."""

    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars < 0:
        raise ValueError("max_chars must be a non-negative integer")
    if max_chars == 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= len(TRUNCATION_MARKER):
        return text[:max_chars]
    return text[: max_chars - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER


def scrub_logs(logs: str, *, max_chars: int = DEFAULT_MAX_LOGS_CHARS) -> str:
    """Scrub secrets/PII from free-form logs and bound their length."""

    return truncate_text(scrub_text(logs or ""), max_chars)


# ===========================================================================
# Payload helpers
# ===========================================================================
def extract_payload_text(payload: Any, *, max_depth: int = 4, max_chars: int = 20_000) -> str:
    """Collect scrubbed strings for log/error fields from nested JSON payloads."""

    parts: list[str] = []
    collected = 0

    def walk(node: Any, depth: int) -> None:
        nonlocal collected
        if depth > max_depth or collected >= max_chars:
            return
        if isinstance(node, Mapping):
            for key, value in node.items():
                if collected >= max_chars:
                    return
                if not isinstance(key, str) or is_sensitive_key(key):
                    continue
                lowered = key.strip().lower()
                if lowered in _PAYLOAD_TEXT_KEYS and isinstance(value, str) and value.strip():
                    cleaned = scrub_text(value)
                    chunk = f"[{lowered}]\n{cleaned}"
                    parts.append(chunk)
                    collected += len(chunk)
                elif isinstance(value, (Mapping, list, tuple)):
                    walk(value, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in node[:50]:
                if collected >= max_chars:
                    return
                walk(item, depth + 1)

    walk(payload, 0)
    return truncate_text("\n".join(parts), max_chars)


# ===========================================================================
# Pure extraction helpers
# ===========================================================================
def _trim_frame_list(frames: list[StackFrame], limit: int) -> list[StackFrame]:
    if len(frames) <= limit:
        return frames
    return frames[-limit:]


def _checkout_relative_existing(
    checkout_resolved: Path,
    raw_file: str,
) -> str | None:
    """Map a traceback file path to an existing repo-relative file, safely."""

    normalized = raw_file.strip().replace("\\", "/")
    if len(normalized) >= 2 and normalized[1] == ":":
        normalized = normalized[2:]
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." or part == ".git" for part in parts):
        return None
    # Try longest suffix first so CI absolute paths map to checkout-relative paths.
    for start in range(0, len(parts)):
        candidate = "/".join(parts[start:])
        if not candidate or len(candidate) > 1024:
            continue
        try:
            resolved = checkout_resolved.joinpath(*candidate.split("/")).resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(checkout_resolved):
            continue
        if resolved.is_file():
            return resolved.relative_to(checkout_resolved).as_posix()
    return None


def _normalize_frame_file(
    raw_file: str,
    *,
    checkout_resolved: Path | None = None,
) -> str:
    cleaned = scrub_text(raw_file.strip())
    if checkout_resolved is None:
        return cleaned
    relative = _checkout_relative_existing(checkout_resolved, cleaned)
    return relative if relative is not None else cleaned


def extract_stack_frames(
    text: str,
    *,
    limit: int = DEFAULT_MAX_STACK_FRAMES,
    checkout: str | Path | None = None,
) -> list[StackFrame]:
    """Parse Python, Node and Go stack frames from scrubbed text.

    Returns up to the final ``limit`` frames (closest to the failure site for
    Python/Node tracebacks). Files are normalized to repo-relative paths when
    they resolve inside ``checkout``.
    """

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    checkout_resolved = Path(checkout).resolve() if checkout is not None else None
    scrubbed = scrub_text(text or "")
    frames: list[StackFrame] = []
    previous_line = ""
    for raw_line in scrubbed.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        frame: StackFrame | None = None
        python_match = _PY_FRAME_RE.match(line)
        if python_match:
            frame = StackFrame(
                file=_normalize_frame_file(
                    python_match.group("file"), checkout_resolved=checkout_resolved
                ),
                line=int(python_match.group("line")),
                function=scrub_text(python_match.group("function").strip()),
            )
        else:
            go_match = _GO_FRAME_RE.match(line)
            if go_match:
                function: str | None = None
                func_match = _GO_FUNC_RE.match(previous_line)
                if func_match:
                    function = scrub_text(func_match.group("function"))
                frame = StackFrame(
                    file=_normalize_frame_file(
                        go_match.group("file"), checkout_resolved=checkout_resolved
                    ),
                    line=int(go_match.group("line")),
                    function=function,
                )
            else:
                node_match = _NODE_FRAME_RE.match(line)
                if node_match:
                    raw_func = node_match.group("function")
                    frame = StackFrame(
                        file=_normalize_frame_file(
                            node_match.group("file"), checkout_resolved=checkout_resolved
                        ),
                        line=int(node_match.group("line")),
                        function=scrub_text(raw_func.strip()) if raw_func else None,
                    )
        if frame is not None:
            frames.append(frame)
        previous_line = line
    return _trim_frame_list(frames, limit)


def extract_failing_tests(
    text: str,
    *,
    limit: int = DEFAULT_MAX_FAILING_TESTS,
) -> list[str]:
    """Extract failing test identifiers from pytest/unittest/Go/Node/TAP output."""

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    scrubbed = scrub_text(text or "")
    tests: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        cleaned = scrub_text(name.strip()).strip(":, ")
        if not cleaned or cleaned in _FAILED_TEST_SKIP_VALUES:
            return
        if len(cleaned) > 300:
            cleaned = cleaned[:300]
        if cleaned not in seen:
            seen.add(cleaned)
            tests.append(cleaned)

    for line in scrubbed.splitlines():
        unittest_match = _UNITTEST_FAILED_RE.match(line)
        if unittest_match:
            add(f"{unittest_match.group(2)}.{unittest_match.group(1)}")
            continue
        pytest_match = _PYTEST_FAILED_RE.match(line)
        if pytest_match:
            add(pytest_match.group(1))
            continue
        go_match = _GO_FAILED_RE.match(line)
        if go_match:
            add(go_match.group(1))
            continue
        tap_match = _TAP_FAILED_RE.match(line)
        if tap_match:
            add(tap_match.group(1))
            continue
        node_match = _NODE_FAILED_RE.match(line)
        if node_match:
            add(node_match.group(1))
    return tests[:limit]


def extract_error_message(text: str, *, max_chars: int = DEFAULT_MAX_ERROR_CHARS) -> str:
    """Pick the last exception-looking line (else last non-empty line), scrubbed."""

    scrubbed = scrub_text(text or "")
    lines = [line.strip() for line in scrubbed.splitlines() if line.strip()]
    picked = ""
    for line in lines:
        if _EXCEPTION_LINE_RE.match(line):
            picked = line
    if not picked and lines:
        picked = lines[-1]
    return truncate_text(scrub_text(picked), max_chars)


def _file_from_test_identifier(identifier: str) -> str | None:
    head = identifier.split("::", 1)[0].strip()
    if "::" not in identifier or not head:
        return None
    lowered = head.lower()
    if "." in lowered.rsplit("/", 1)[-1] or "/" in head:
        return head.replace("\\", "/")
    return None


# ===========================================================================
# Budget enforcement
# ===========================================================================
def _serialized_tokens(bundle: EvidenceBundle) -> int:
    return estimate_tokens(bundle.compact_json())


def _shrink_largest_manifest(bundle: EvidenceBundle, step: int) -> bool:
    if not bundle.dependency_manifests:
        return False
    key = max(bundle.dependency_manifests, key=lambda name: len(bundle.dependency_manifests[name]))
    value = bundle.dependency_manifests[key]
    if len(value) <= step:
        del bundle.dependency_manifests[key]
    else:
        bundle.dependency_manifests[key] = truncate_text(value, len(value) - step)
    return True


def _shrink_recent_commits(bundle: EvidenceBundle, step: int) -> bool:
    if not bundle.recent_commits:
        return False
    commit = max(bundle.recent_commits, key=lambda item: sum(len(f) for f in item.files))
    if commit.files:
        commit.files.pop()
    elif len(commit.subject) > 8:
        commit.subject = commit.subject[: max(1, len(commit.subject) - step)]
    else:
        bundle.recent_commits.pop()
    return True


def _shrink_stack_frames(bundle: EvidenceBundle, step: int) -> bool:
    if not bundle.stack_frames:
        return False
    if len(bundle.stack_frames) > 1:
        bundle.stack_frames.pop(0)
    else:
        frame = bundle.stack_frames[0]
        if frame.function is not None:
            frame.function = None
        elif len(frame.file) > 4:
            frame.file = frame.file[: max(1, len(frame.file) - step)]
        else:
            bundle.stack_frames.pop()
    return True


def _shrink_once(bundle: EvidenceBundle, excess_chars: int) -> bool:
    """Reduce the bundle by roughly ``excess_chars``; return False when empty."""

    step = max(excess_chars, 16)
    if bundle.logs_excerpt:
        bundle.logs_excerpt = (
            ""
            if len(bundle.logs_excerpt) <= step
            else truncate_text(bundle.logs_excerpt, len(bundle.logs_excerpt) - step)
        )
        return True
    if bundle.diff_excerpt:
        bundle.diff_excerpt = (
            ""
            if len(bundle.diff_excerpt) <= step
            else truncate_text(bundle.diff_excerpt, len(bundle.diff_excerpt) - step)
        )
        return True
    if _shrink_largest_manifest(bundle, step):
        return True
    if _shrink_recent_commits(bundle, step):
        return True
    if _shrink_stack_frames(bundle, step):
        return True
    if bundle.related_files:
        bundle.related_files.pop()
        return True
    if bundle.symbol_definitions:
        bundle.symbol_definitions.pop()
        return True
    if bundle.failing_tests:
        bundle.failing_tests.pop()
        return True
    if bundle.error_message:
        bundle.error_message = (
            ""
            if len(bundle.error_message) <= step
            else truncate_text(bundle.error_message, len(bundle.error_message) - step)
        )
        return True
    if len(bundle.title) > 1:
        bundle.title = bundle.title[: max(1, len(bundle.title) - step)]
        return True
    if bundle.source:
        bundle.source = ""
        return True
    return False


def enforce_token_budget(
    bundle: EvidenceBundle,
    token_budget: int = DEFAULT_TOKEN_BUDGET,
) -> EvidenceBundle:
    """Return a copy trimmed (lowest-priority content first) to fit the budget."""

    if (
        not isinstance(token_budget, int)
        or isinstance(token_budget, bool)
        or token_budget < MIN_TOKEN_BUDGET
    ):
        raise ValueError(f"token_budget must be an integer >= {MIN_TOKEN_BUDGET}")
    result = bundle.model_copy(deep=True)
    result.truncated = False
    result.estimated_tokens = 0
    for _ in range(2000):
        measured = _serialized_tokens(result)
        if result.estimated_tokens != measured:
            result.estimated_tokens = measured
        current = _serialized_tokens(result)
        if current <= token_budget:
            if result.estimated_tokens != current:
                result.estimated_tokens = current
                if _serialized_tokens(result) <= token_budget:
                    break
                continue
            break
        excess_chars = max(1, current - token_budget) * CHARS_PER_TOKEN
        if not _shrink_once(result, excess_chars):
            raise ValueError("token_budget is too small for the evidence bundle")
        result.truncated = True
    else:  # pragma: no cover - defensive guard
        raise ValueError("could not fit evidence bundle within token budget")
    return result


# ===========================================================================
# Bundle builder
# ===========================================================================
def _validate_positive_int(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _existing_touching_paths(
    checkout_resolved: Path,
    frames: Sequence[StackFrame],
    failing_tests: Sequence[str],
    related_files: Sequence[str],
) -> list[str]:
    candidates: list[str] = [frame.file for frame in frames]
    for test_id in failing_tests:
        file_part = _file_from_test_identifier(test_id)
        if file_part:
            candidates.append(file_part)
    candidates.extend(related_files[:5])
    touching: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        normalized = candidate.replace("\\", "/").strip()
        parts = [part for part in normalized.split("/") if part not in ("", ".")]
        if not parts or any(part in {"..", ".git"} for part in parts):
            continue
        try:
            resolved = checkout_resolved.joinpath(*parts).resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(checkout_resolved) or not resolved.is_file():
            continue
        relative = resolved.relative_to(checkout_resolved).as_posix()
        if relative not in seen:
            seen.add(relative)
            touching.append(relative)
    return touching


def _commit_evidence(commits: Sequence[CommitInfo], *, limit: int) -> list[CommitEvidence]:
    evidence: list[CommitEvidence] = []
    for commit in commits[:limit]:
        evidence.append(
            CommitEvidence(
                sha=commit.sha,
                short_sha=commit.short_sha,
                author=scrub_text(commit.author)[:120],
                date=commit.date,
                subject=scrub_text(commit.subject)[:300],
                files=[scrub_text(path)[:300] for path in commit.files[:10]],
            )
        )
    return evidence


def build_evidence_bundle(
    *,
    title: str,
    source: str = "manual",
    logs: str = "",
    stack_trace: str | None = None,
    diff: str | None = None,
    error_message: str | None = None,
    raw_payload: Mapping[str, Any] | None = None,
    checkout: str | Path | None = None,
    repository_root: str | Path | None = None,
    token_budget: int = DEFAULT_TOKEN_BUDGET,
    max_stack_frames: int = DEFAULT_MAX_STACK_FRAMES,
    max_failing_tests: int = DEFAULT_MAX_FAILING_TESTS,
    max_related_files: int = DEFAULT_MAX_RELATED_FILES,
    max_commits: int = DEFAULT_MAX_COMMITS,
    max_log_chars: int = DEFAULT_MAX_LOGS_CHARS,
    max_diff_chars: int = DEFAULT_MAX_DIFF_CHARS,
    max_manifest_chars: int = DEFAULT_MAX_MANIFEST_CHARS,
    max_error_chars: int = DEFAULT_MAX_ERROR_CHARS,
) -> EvidenceBundle:
    """Build a scrubbed, token-budgeted evidence bundle using only code.

    Containment errors for an explicitly supplied checkout propagate; missing
    Git history degrades to an empty commit list instead of failing ingestion.
    """

    if (
        not isinstance(token_budget, int)
        or isinstance(token_budget, bool)
        or token_budget < MIN_TOKEN_BUDGET
    ):
        raise ValueError(f"token_budget must be an integer >= {MIN_TOKEN_BUDGET}")
    _validate_positive_int("max_stack_frames", max_stack_frames)
    _validate_positive_int("max_failing_tests", max_failing_tests)
    _validate_positive_int("max_related_files", max_related_files)
    _validate_positive_int("max_commits", max_commits)
    _validate_positive_int("max_log_chars", max_log_chars)
    _validate_positive_int("max_diff_chars", max_diff_chars)
    _validate_positive_int("max_manifest_chars", max_manifest_chars)
    _validate_positive_int("max_error_chars", max_error_chars)

    clean_title = scrub_text(title or "").strip() or "Untitled incident"
    clean_source = scrub_text(source or "manual").strip() or "manual"
    payload_text = extract_payload_text(raw_payload) if raw_payload is not None else ""

    raw_logs = scrub_text(logs or "")
    if not raw_logs.strip() and stack_trace:
        raw_logs = scrub_text(stack_trace)
    if not raw_logs.strip() and payload_text:
        raw_logs = payload_text
    logs_excerpt = truncate_text(raw_logs, max_log_chars)

    analysis_text = scrub_text(
        "\n".join(
            part
            for part in (payload_text, logs or "", stack_trace or "", error_message or "")
            if part and str(part).strip()
        )
    )
    analysis_text = truncate_text(analysis_text, DEFAULT_MAX_ANALYSIS_CHARS)

    checkout_resolved: Path | None = None
    if checkout is not None:
        checkout_resolved = resolve_checkout_path(checkout, repository_root)

    stack_frames = extract_stack_frames(
        analysis_text,
        limit=max_stack_frames,
        checkout=checkout_resolved,
    )
    failing_tests = extract_failing_tests(analysis_text, limit=max_failing_tests)

    if error_message is not None and error_message.strip():
        clean_error = truncate_text(scrub_text(error_message).strip(), max_error_chars)
    else:
        clean_error = extract_error_message(analysis_text, max_chars=max_error_chars)

    where_clause = ""
    for frame in stack_frames:
        where_clause += f" {frame.file}"
    for test_id in failing_tests:
        where_clause += f" {test_id}"

    dependency_manifests: dict[str, str] = {}
    related_files: list[str] = []
    symbol_definitions: list[SymbolDefinitionEvidence] = []
    recent_commits: list[CommitEvidence] = []
    if checkout_resolved is not None:
        raw_manifests = get_dependency_manifest(
            checkout_resolved,
            max_chars=max_manifest_chars,
            repository_root=repository_root,
        )
        dependency_manifests = {
            name: truncate_text(scrub_text(content), max_manifest_chars)
            for name, content in raw_manifests.items()
        }
        symbol_query = "\n".join(
            part for part in (clean_title, clean_error, analysis_text) if part and part.strip()
        )
        raw_symbols = find_symbol_definitions(
            checkout_resolved,
            symbol_query,
            title=clean_title,
            repository_root=repository_root,
        )
        symbol_definitions = [
            SymbolDefinitionEvidence(
                symbol=item.symbol,
                kind=item.kind,
                file=item.file,
                line=item.line,
                snippet=truncate_text(scrub_text(item.snippet), SYMBOL_SNIPPET_MAX_CHARS),
            )
            for item in raw_symbols
        ]
        query = "\n".join(
            part
            for part in (
                clean_error,
                where_clause,
                raw_logs[:4000],
                scrub_text(diff or "")[:2000],
            )
            if part and part.strip()
        )
        ranked_related: list[str] = []
        if query.strip():
            ranked_related = find_related_files(
                checkout_resolved,
                query,
                max_results=max_related_files,
                repository_root=repository_root,
            )
        merged_related: list[str] = []
        for path in (*[item.file for item in symbol_definitions], *ranked_related):
            if path not in merged_related:
                merged_related.append(path)
        related_files = merged_related[:max_related_files]
        touching = _existing_touching_paths(checkout_resolved, stack_frames, failing_tests, [])
        if not touching and related_files:
            touching = _existing_touching_paths(checkout_resolved, [], [], related_files[:3])
        try:
            commits = get_recent_commits(
                checkout_resolved,
                limit=max_commits,
                paths=touching or None,
                repository_root=repository_root,
            )
        except GitCommandError:
            commits = []
        recent_commits = _commit_evidence(commits, limit=max_commits)

    bundle = EvidenceBundle(
        title=clean_title,
        source=clean_source,
        error_message=clean_error,
        stack_frames=stack_frames,
        failing_tests=failing_tests,
        recent_commits=recent_commits,
        related_files=related_files,
        symbol_definitions=symbol_definitions,
        dependency_manifests=dependency_manifests,
        logs_excerpt=logs_excerpt,
        diff_excerpt=truncate_text(scrub_text(diff or ""), max_diff_chars),
    )
    return enforce_token_budget(bundle, token_budget)
