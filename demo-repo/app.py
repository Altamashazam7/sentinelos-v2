"""Disposable demo app for SentinelOS end-to-end demos.

This module intentionally contains one small pricing bug: ``apply_discount``
ignores the requested discount percentage. ``test_app.py`` fails because of it.
"""

from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(title="SentinelOS Demo Repo")


def apply_discount(price: float, discount_percent: float) -> float:
    """Return the final price after applying ``discount_percent``.

    BUG: the discount percentage is ignored.
    """

    if price < 0:
        raise ValueError("price must be non-negative")
    if not 0 <= discount_percent <= 100:
        raise ValueError("discount_percent must be between 0 and 100")
    final_price = float(price)
    return round(final_price, 2)


@app.get("/price")
def price(amount: float, discount_percent: float = 0.0) -> dict[str, float]:
    """Return a quoted final price."""

    return {"final_price": apply_discount(amount, discount_percent)}
