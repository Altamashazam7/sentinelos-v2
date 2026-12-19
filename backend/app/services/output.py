"""Shared output-size helpers for sandbox and evidence persistence."""

from __future__ import annotations

DEFAULT_MAX_OUTPUT_BYTES = 65_536


def truncate_output(text: str, max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES) -> str:
    """Bound ``text`` to ``max_bytes`` UTF-8 bytes with head+tail truncation.

    Short outputs are returned unchanged. Oversized outputs keep the leading
    and trailing portions (never splitting a multi-byte UTF-8 sequence) and
    insert a ``[truncated N bytes]`` marker, where ``N`` is the number of UTF-8
    bytes removed from the original string. The returned string always encodes
    to at most ``max_bytes`` bytes.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")

    encoded = text.encode("utf-8")
    total = len(encoded)
    if total <= max_bytes:
        return text

    # Reserve enough room for the widest possible marker (removed <= total).
    full_marker = f"\n...[truncated {total} bytes]...\n"
    reserve = len(full_marker)
    if max_bytes < reserve:
        # Pathological tiny budget: return a bounded ASCII marker only.
        return full_marker.encode("ascii")[:max_bytes].decode("ascii")

    available = max_bytes - reserve
    head_budget = available // 2
    tail_budget = available - head_budget
    head_text = encoded[:head_budget].decode("utf-8", errors="ignore")
    tail_text = encoded[-tail_budget:].decode("utf-8", errors="ignore") if tail_budget > 0 else ""
    kept_bytes = len(head_text.encode("utf-8")) + len(tail_text.encode("utf-8"))
    removed = total - kept_bytes
    marker = f"\n...[truncated {removed} bytes]...\n"
    return f"{head_text}{marker}{tail_text}"


__all__ = ["DEFAULT_MAX_OUTPUT_BYTES", "truncate_output"]
