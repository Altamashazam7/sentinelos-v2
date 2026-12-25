"""Shared 64 KB sandbox output truncation helper tests."""

from __future__ import annotations

import pytest

from app.services.output import (
    DEFAULT_MAX_OUTPUT_BYTES,
    format_failure_excerpt,
    strip_pytest_warning_noise,
    truncate_output,
    truncate_output_tail,
)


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


def test_failure_excerpt_strips_pytest_warning_noise_and_preserves_assertion_tail() -> None:
    warning = (
        "/usr/local/lib/python3.12/site-packages/pytest_asyncio/plugin.py:306: "
        "PytestDeprecationWarning: The configuration option "
        '"asyncio_default_fixture_loop_scope" is unset.\n'
        "See page https://pytest-asyncio.readthedocs.io/en/latest/reference/"
        "configuration.html#asyncio_default_fixture_loop_scope for information.\n"
    )
    text = (
        warning
        + "middle noise line\n" * 400
        + "=================================== FAILURES ===================================\n"
        + "E   AssertionError: expected Decimal('2') got 2.0\n"
        + "FAILED tests/test_charges_regression.py::test_charge_returns_decimal - AssertionError\n"
    )
    excerpt = format_failure_excerpt(text, max_bytes=300)

    assert "PytestDeprecationWarning" not in excerpt
    assert "See page https://pytest-asyncio" not in excerpt
    assert "FAILURES" in excerpt
    assert excerpt.endswith("AssertionError")
    assert len(excerpt.encode("utf-8")) <= 300
    assert "truncated" in excerpt

    assert format_failure_excerpt("  AssertionError: boom  \n") == "AssertionError: boom"
    assert format_failure_excerpt(warning) == ""
    assert strip_pytest_warning_noise("keep me\n" + warning + "keep too\n") == (
        "keep me\nkeep too\n"
    )

    tail = truncate_output_tail("HEAD-" + ("x" * 5000) + "-AssertionError", max_bytes=128)
    assert len(tail.encode("utf-8")) <= 128
    assert tail.endswith("-AssertionError")
    assert "HEAD-" not in tail
    assert tail.startswith("...[truncated ")
    with pytest.raises(ValueError):
        truncate_output_tail("text", max_bytes=0)
    with pytest.raises(TypeError):
        strip_pytest_warning_noise(b"not text")  # type: ignore[arg-type]


def test_invalid_arguments_raise() -> None:
    with pytest.raises(TypeError):
        truncate_output(b"not a string")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        truncate_output("some text", max_bytes=0)
    with pytest.raises(ValueError):
        truncate_output("some text", max_bytes=-1)
    with pytest.raises(ValueError):
        truncate_output("some text", max_bytes=True)  # type: ignore[arg-type]
