"""Server-side Stripe Checkout creation for authenticated Telegram users."""

from __future__ import annotations

import os
from dataclasses import dataclass

import stripe
from sqlalchemy.exc import IntegrityError

from models import StripeCheckoutSession, User
from services.database import Database
from services.products import InvalidProduct, get_product


class StripeCheckoutError(RuntimeError):
    """Raised when a Checkout Session cannot safely be created."""


class StripeConfigurationError(StripeCheckoutError):
    """Raised when Stripe is not configured for server-side use."""


@dataclass(frozen=True)
class CreatedCheckoutSession:
    """Minimal Checkout data safe to return to an authenticated browser."""

    stripe_session_id: str
    url: str


def _stripe_secret_key() -> str:
    secret_key = os.environ.get("STRIPE_SECRET_KEY")
    if not secret_key:
        raise StripeConfigurationError("Stripe Checkout is not configured")
    return secret_key


def _stripe_value(value: object, key: str) -> str | None:
    if isinstance(value, dict):
        item = value.get(key)
    else:
        item = getattr(value, key, None)
    return item if isinstance(item, str) else None


def create_checkout_session_for_user(
    database: Database,
    *,
    user_id: int,
    product_key: str,
    success_url: str,
    cancel_url: str,
) -> CreatedCheckoutSession:
    """Create and persist a Checkout Session from trusted local state only."""
    try:
        product = get_product(product_key)
    except InvalidProduct as error:
        raise StripeCheckoutError("The selected product is unavailable") from error

    with database.session_factory() as database_session:
        user = database_session.get(User, user_id)
        if user is None or user.telegram_user_id is None:
            raise StripeCheckoutError("The authenticated Telegram user is unavailable")

        metadata = {
            "telegram_user_id": str(user.telegram_user_id),
            "user_id": str(user.id),
            "product": product.key,
        }
        try:
            stripe.api_key = _stripe_secret_key()
            stripe_session = stripe.checkout.Session.create(
                line_items=[{"price": product.stripe_price_id, "quantity": 1}],
                mode=product.stripe_mode,
                success_url=success_url,
                cancel_url=cancel_url,
                metadata=metadata,
                client_reference_id=str(user.id),
            )
        except stripe.error.StripeError as error:
            raise StripeCheckoutError("Stripe Checkout could not be created") from error

        stripe_session_id = _stripe_value(stripe_session, "id")
        checkout_url = _stripe_value(stripe_session, "url")
        if not stripe_session_id or not checkout_url:
            raise StripeCheckoutError("Stripe returned an incomplete Checkout Session")

        checkout_record = StripeCheckoutSession(
            stripe_session_id=stripe_session_id,
            user_id=user.id,
            product=product.key,
            stripe_price_id=product.stripe_price_id,
            mode=product.stripe_mode,
            status="created",
        )
        database_session.add(checkout_record)
        try:
            database_session.commit()
        except IntegrityError as error:
            database_session.rollback()
            raise StripeCheckoutError("Stripe Checkout could not be saved") from error

    return CreatedCheckoutSession(stripe_session_id=stripe_session_id, url=checkout_url)