"""Validated products that can start the purchase authentication flow."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    """Safe internal representation of a purchase option."""

    key: str
    label: str
    price: str
    stripe_price_id: str
    stripe_mode: str


PRODUCTS: dict[str, Product] = {
    "model_access": Product(
        key="model_access",
        label="Model Access",
        price="€2.49 / week",
        stripe_price_id="price_1U8kuJJonwhQYrsikbQMK47N",
        stripe_mode="subscription",
    ),
    "weekly": Product(
        key="weekly",
        label="Weekly",
        price="€6.99 / week",
        stripe_price_id="price_1U8ksmJonwhQYrsiVKxMVoPe",
        stripe_mode="subscription",
    ),
    "monthly": Product(
        key="monthly",
        label="Monthly",
        price="€19.99 / month",
        stripe_price_id="price_1U8ktTJonwhQYrsiS2uV5Jnw",
        stripe_mode="subscription",
    ),
    "lifetime": Product(
        key="lifetime",
        label="Lifetime",
        price="€59.99 one-time",
        stripe_price_id="price_1U8ku6JonwhQYrsi7fyVRS7T",
        stripe_mode="payment",
    ),
}


class InvalidProduct(ValueError):
    """Raised when a browser-provided product is not whitelisted."""


def get_product(product_key: str | None) -> Product:
    """Return a whitelisted product or reject the browser input."""
    if not isinstance(product_key, str) or product_key not in PRODUCTS:
        raise InvalidProduct("Unknown product")
    return PRODUCTS[product_key]