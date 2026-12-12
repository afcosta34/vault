"""Signature verification and idempotent persistence for Stripe webhooks."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import stripe
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from models import StripeCheckoutSession, StripeWebhookEvent, User
from services.database import Database
from services.products import InvalidProduct, get_product


class StripeWebhookError(RuntimeError):
    """Raised when a verified Stripe event is not valid for this application."""


class StripeWebhookSignatureError(StripeWebhookError):
    """Raised when Stripe cannot verify a webhook signature."""


@dataclass(frozen=True)
class WebhookResult:
    """Outcome of idempotent webhook processing."""

    duplicate: bool
    handled: bool


def _verify_webhook(
    payload: bytes,
    signature: str,
    webhook_secret: str | None,
) -> dict[str, Any]:
    """Validate a raw Stripe payload against one endpoint signing secret."""
    if not webhook_secret:
        raise StripeWebhookError("Stripe webhook is not configured")
    try:
        event = stripe.Webhook.construct_event(payload, signature, webhook_secret)
    except (ValueError, stripe.error.SignatureVerificationError) as error:
        raise StripeWebhookSignatureError("Stripe webhook signature is invalid") from error
    if isinstance(event, dict):
        return event
    return event.to_dict()


def verify_stripe_webhook(payload: bytes, signature: str) -> dict[str, Any]:
    """Validate the existing Stripe Checkout webhook signature."""
    return _verify_webhook(
        payload,
        signature,
        os.environ.get("STRIPE_WEBHOOK_SECRET"),
    )


def verify_payment_link_webhook(payload: bytes, signature: str) -> dict[str, Any]:
    """Validate Payment Link webhook signatures without replacing the legacy secret."""
    return _verify_webhook(
        payload,
        signature,
        os.environ.get("STRIPE_PAYMENT_LINK_WEBHOOK_SECRET")
        or os.environ.get("STRIPE_WEBHOOK_SECRET"),
    )


def _value(source: object, key: str) -> Any:
    if isinstance(source, dict):
        return source.get(key)
    return getattr(source, key, None)


def _stripe_id(source: object, key: str) -> str | None:
    value = _value(source, key)
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        nested_id = value.get("id")
        return nested_id if isinstance(nested_id, str) else None
    nested_id = getattr(value, "id", None)
    return nested_id if isinstance(nested_id, str) else None


def _metadata_value(metadata: object, key: str) -> str | None:
    if isinstance(metadata, dict):
        value = metadata.get(key)
    else:
        value = getattr(metadata, key, None)
    return value if isinstance(value, str) else None


def _record_completed_checkout(
    database_session: Any,
    checkout: object,
) -> None:
    stripe_session_id = _stripe_id(checkout, "id")
    if not stripe_session_id:
        raise StripeWebhookError("Stripe Checkout Session is missing an ID")

    metadata = _value(checkout, "metadata") or {}
    product_key = _metadata_value(metadata, "product")
    user_id_value = _metadata_value(metadata, "user_id")
    telegram_user_id = _metadata_value(metadata, "telegram_user_id")
    try:
        product = get_product(product_key)
        user_id = int(user_id_value) if user_id_value is not None else 0
    except (InvalidProduct, ValueError):
        raise StripeWebhookError("Stripe Checkout metadata is invalid") from None

    user = database_session.get(User, user_id)
    if user is None or str(user.telegram_user_id) != telegram_user_id:
        raise StripeWebhookError("Stripe Checkout user metadata is invalid")

    checkout_record = database_session.scalar(
        select(StripeCheckoutSession).where(
            StripeCheckoutSession.stripe_session_id == stripe_session_id
        )
    )
    if checkout_record is None:
        raise StripeWebhookError("Stripe Checkout Session is unknown")
    if (
        checkout_record.user_id != user.id
        or checkout_record.product != product.key
        or checkout_record.stripe_price_id != product.stripe_price_id
    ):
        raise StripeWebhookError("Stripe Checkout Session metadata does not match")

    mode = _value(checkout, "mode")
    if mode != product.stripe_mode:
        raise StripeWebhookError("Stripe Checkout mode does not match the product")

    payment_status = _value(checkout, "payment_status")
    if not isinstance(payment_status, str):
        raise StripeWebhookError("Stripe Checkout payment status is missing")

    checkout_record.payment_status = payment_status
    checkout_record.stripe_customer_id = _stripe_id(checkout, "customer")
    checkout_record.stripe_payment_intent_id = _stripe_id(checkout, "payment_intent")
    checkout_record.stripe_subscription_id = _stripe_id(checkout, "subscription")
    if payment_status == "paid":
        checkout_record.status = "paid"
    elif product.stripe_mode == "subscription" and payment_status == "no_payment_required":
        checkout_record.status = "completed"
    else:
        checkout_record.status = "completed_pending_payment"


def process_stripe_webhook(database: Database, event: dict[str, Any]) -> WebhookResult:
    """Persist one verified Stripe event and ignore duplicate deliveries."""
    event_id = event.get("id")
    event_type = event.get("type")
    if not isinstance(event_id, str) or not isinstance(event_type, str):
        raise StripeWebhookError("Stripe webhook event is malformed")

    with database.session_factory() as database_session:
        if database_session.get(StripeWebhookEvent, event_id) is not None:
            return WebhookResult(duplicate=True, handled=False)

        database_session.add(
            StripeWebhookEvent(stripe_event_id=event_id, event_type=event_type)
        )
        try:
            database_session.flush()
        except IntegrityError:
            database_session.rollback()
            return WebhookResult(duplicate=True, handled=False)

        try:
            if event_type == "checkout.session.completed":
                event_data = event.get("data")
                checkout = event_data.get("object") if isinstance(event_data, dict) else None
                if not isinstance(checkout, dict):
                    raise StripeWebhookError("Stripe Checkout event is malformed")
                _record_completed_checkout(database_session, checkout)
            database_session.commit()
        except IntegrityError as error:
            database_session.rollback()
            raise StripeWebhookError("Stripe Checkout record conflicts") from error
        except Exception:
            database_session.rollback()
            raise

    return WebhookResult(
        duplicate=False,
        handled=event_type == "checkout.session.completed",
    )