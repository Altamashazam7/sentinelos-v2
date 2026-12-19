"""Failing regression test for the disposable SentinelOS demo repo."""

from __future__ import annotations

from app import apply_discount


def test_discount_reduces_price() -> None:
    assert apply_discount(100.0, 20.0) == 80.0


def test_no_discount_returns_same_price() -> None:
    assert apply_discount(100.0, 0.0) == 100.0


def test_invalid_discount_is_rejected() -> None:
    try:
        apply_discount(100.0, 150.0)
    except ValueError:
        return
    raise AssertionError("expected ValueError for discount_percent > 100")
