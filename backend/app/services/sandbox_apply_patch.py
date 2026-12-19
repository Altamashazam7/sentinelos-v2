"""Standalone pure-Python unified diff applier executed inside sandboxes.

This module intentionally has **no dependency on the rest of SentinelOS** so the
exact same file can be mounted/copied into the minimal sandbox image (which has
only Python + pytest, no ``git`` or ``patch`` binary).

Usage::

    python3 sandbox_apply_patch.py <workspace_root> <patch_file>
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)
_FORBIDDEN_SEGMENTS = frozenset({".git", ".github"})


class PatchApplyError(RuntimeError):
    """The unified diff could not be applied safely or cleanly."""


def _parse_header_path(raw: str) -> str | None:
    value = raw.split("\t", 1)[0].strip()
    if value == "/dev/null":
        return None
    if value.startswith(("a/", "b/")):
        value = value[2:]
    if not value:
        raise PatchApplyError("empty path in unified diff header")
    return value


def _safe_target(root: Path, rel_path: str) -> Path:
    if not rel_path or rel_path.startswith(("/", "\\")) or "\\" in rel_path or "\x00" in rel_path:
        raise PatchApplyError(f"unsafe path in patch: {rel_path!r}")
    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise PatchApplyError(f"unsafe path in patch: {rel_path!r}")
    if any(part in _FORBIDDEN_SEGMENTS for part in parts):
        raise PatchApplyError(f"forbidden path in patch: {rel_path!r}")
    root_resolved = root.resolve()
    target = (root_resolved / rel_path).resolve()
    if target != root_resolved and root_resolved not in target.parents:
        raise PatchApplyError(f"path escapes workspace: {rel_path!r}")
    return target


def _read_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if text == "":
        return []
    return text.splitlines()


def _apply_hunks(
    original: list[str],
    hunks: list[tuple[int, int, list[tuple[str, str]]]],
) -> tuple[list[str], bool]:
    output: list[str] = []
    orig_pos = 0
    omit_final_newline = False

    for old_start, old_count, hunk_lines in hunks:
        start_index = old_start - 1 if old_count > 0 else old_start
        if start_index < orig_pos or start_index > len(original):
            raise PatchApplyError(f"hunk start {old_start} is out of range")
        output.extend(original[orig_pos:start_index])
        idx = start_index
        for tag, content in hunk_lines:
            if tag == " ":
                if idx >= len(original) or original[idx] != content:
                    raise PatchApplyError(f"context mismatch at original line {idx + 1}")
                output.append(original[idx])
                idx += 1
                omit_final_newline = False
            elif tag == "-":
                if idx >= len(original) or original[idx] != content:
                    raise PatchApplyError(f"removal mismatch at original line {idx + 1}")
                idx += 1
            elif tag == "+":
                output.append(content)
                omit_final_newline = False
            elif tag == "no-newline":
                omit_final_newline = True
            else:  # pragma: no cover - parser rejects unknown tags
                raise PatchApplyError(f"unknown hunk tag: {tag!r}")
        orig_pos = idx
    output.extend(original[orig_pos:])
    return output, omit_final_newline


def _parse_hunks(
    lines: list[str], start: int
) -> tuple[list[tuple[int, int, list[tuple[str, str]]]], int]:
    hunks: list[tuple[int, int, list[tuple[str, str]]]] = []
    i = start
    total = len(lines)
    while i < total:
        line = lines[i]
        if line.startswith("diff --git "):
            break
        if line.startswith("--- ") and i + 1 < total and lines[i + 1].startswith("+++ "):
            break
        if not line.startswith("@@ "):
            i += 1
            continue
        match = _HUNK_HEADER_RE.match(line)
        if match is None:
            raise PatchApplyError(f"malformed hunk header: {line!r}")
        old_start = int(match.group("old_start"))
        old_count = int(match.group("old_count") or "1")
        new_count = int(match.group("new_count") or "1")
        i += 1
        hunk_lines: list[tuple[str, str]] = []
        seen_old = 0
        seen_new = 0
        while i < total and (seen_old < old_count or seen_new < new_count):
            hunk_line = lines[i]
            if hunk_line.startswith("\\ No newline at end of file"):
                hunk_lines.append(("no-newline", ""))
                i += 1
                continue
            if hunk_line == "":
                tag, content = " ", ""
            else:
                tag, content = hunk_line[0], hunk_line[1:]
            if tag == " ":
                seen_old += 1
                seen_new += 1
            elif tag == "-":
                seen_old += 1
            elif tag == "+":
                seen_new += 1
            else:
                raise PatchApplyError(f"unexpected hunk line: {hunk_line!r}")
            hunk_lines.append((tag, content))
            i += 1
        if seen_old != old_count or seen_new != new_count:
            raise PatchApplyError(
                f"hunk line counts do not match header (old {seen_old}/{old_count}, "
                f"new {seen_new}/{new_count})"
            )
        hunks.append((old_start, old_count, hunk_lines))
    return hunks, i


def apply_unified_diff(diff_text: str, root: str | Path) -> list[str]:
    """Apply ``diff_text`` to files under ``root``; return changed relative paths."""

    root_path = Path(root)
    lines = diff_text.splitlines()
    applied: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        if line.startswith("diff --git "):
            i += 1
            continue
        if not line.startswith("--- "):
            i += 1
            continue
        old_rel = _parse_header_path(line[4:])
        if i + 1 >= total or not lines[i + 1].startswith("+++ "):
            raise PatchApplyError("malformed file section: missing +++ header")
        new_rel = _parse_header_path(lines[i + 1][4:])
        hunks, next_index = _parse_hunks(lines, i + 2)
        i = next_index
        if old_rel is None and new_rel is None:
            raise PatchApplyError("patch section cannot have /dev/null on both sides")
        target_rel = new_rel if new_rel is not None else old_rel
        if target_rel is None:  # pragma: no cover - defensive
            raise PatchApplyError("patch section has no target path")
        target = _safe_target(root_path, target_rel)

        if old_rel is None:
            original_lines: list[str] = []
        else:
            source = _safe_target(root_path, old_rel)
            if not source.is_file():
                raise PatchApplyError(f"source file does not exist: {old_rel}")
            original_lines = _read_lines(source)

        if new_rel is None:
            if old_rel is not None:
                source = _safe_target(root_path, old_rel)
                if source.exists():
                    source.unlink()
            applied.append(target_rel)
            continue

        new_lines, omit_final_newline = _apply_hunks(original_lines, hunks)
        target.parent.mkdir(parents=True, exist_ok=True)
        content = "\n".join(new_lines)
        if new_lines and not omit_final_newline:
            content += "\n"
        target.write_text(content, encoding="utf-8")
        if old_rel is not None and old_rel != new_rel:
            source = _safe_target(root_path, old_rel)
            if source.exists():
                source.unlink()
        applied.append(target_rel)
    return applied


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print("usage: sandbox_apply_patch.py <workspace_root> <patch_file>", file=sys.stderr)
        return 2
    root = Path(args[0])
    patch_file = Path(args[1])
    try:
        diff_text = patch_file.read_text(encoding="utf-8")
        applied = apply_unified_diff(diff_text, root)
    except (OSError, PatchApplyError) as exc:
        print(f"patch apply failed: {exc}", file=sys.stderr)
        return 1
    print(f"applied patch to {len(applied)} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
