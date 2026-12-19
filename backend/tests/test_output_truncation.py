"""Shared 64 KB sandbox output truncation helper tests."""

from __future__ import annotations

import pytest

from app.services.output import DEFAULT_MAX_OUTPUT_BYTES, truncate_output


def test_short_and_exact_limit_outputs_are_unchanged() -> None:
    assert truncate_output("") == ""
    assert truncate_output("short output") == "short output"

    exact = "x" * DEFAULT_MAX_OUTPUT_BYTES
    assert truncate_output(exact) == exact


def test_oversized_output_keeps_head_tail_and_marker_within_budget() -> None:
    head = "HEAD-" + "a" * 200
    tail = "b" * 200 + "-TAIL"
    text = head + ("m" * 200_000) + tail

    result = truncate_output(text)

    assert len(result.encode("utf-8")) <= DEFAULT_MAX_OUTPUT_BYTES
    assert result.startswith(head)
    assert result.endswith(tail)
    assert "[truncated " in result
    assert " bytes]" in result


def test_truncation_respects_utf8_multibyte_boundaries() -> None:
    text = ("pre-\u00e9\U0001f680" * 20) + ("\u00e9\U0001f680" * 80_000) + ("tail-\u00e9" * 20)

    result = truncate_output(text, max_bytes=1024)

    encoded = result.encode("utf-8")
    assert len(encoded) <= 1024
    assert "\ufffd" not in result
    assert "[truncated " in result and " bytes]" in result
    assert result.startswith("pre-\u00e9\U0001f680")
    assert result.endswith("tail-\u00e9")


def test_unicode_oversized_default_budget() -> None:
    result = truncate_output("\u20ac" * 100_000)

    assert len(result.encode("utf-8")) <= DEFAULT_MAX_OUTPUT_BYTES
    assert result.startswith("\u20ac")
    assert result.endswith("\u20ac")
    assert "[truncated " in result


def test_tiny_budget_returns_bounded_marker() -> None:
    result = truncate_output("abcdefghij" * 100, max_bytes=16)

    assert len(result.encode("utf-8")) <= 16
    assert result.startswith("\n...[truncated")
    assert result.encode("ascii").decode("ascii") == result


def test_invalid_arguments_raise() -> None:
    with pytest.raises(TypeError):
        truncate_output(b"not a string")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        truncate_output("some text", max_bytes=0)
    with pytest.raises(ValueError):
        truncate_output("some text", max_bytes=-1)
    with pytest.raises(ValueError):
        truncate_output("some text", max_bytes=True)  # type: ignore[arg-type]
