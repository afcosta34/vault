"""Verified Stripe Payment Link email fulfillment."""

from __future__ import annotations

import os
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import stripe
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from models import StripePaymentLinkDelivery
from services.database import Database
from services.resend_purchase_email import (
    ResendPurchaseEmailError,
    send_purchase_confirmation,
)

logger = logging.getLogger(__name__)


PAYMENT_LINK_PRICE_IDS = frozenset(
    {
        "price_1U8kuJJonwhQYrsikbQMK47N",
        "price_1U8ksmJonwhQYrsiVKxMVoPe",
        "price_1U8ktTJonwhQYrsiS2uV5Jnw",
        "price_1U8ku6JonwhQYrsi7fyVRS7T",
    }
)
DELIVERY_PROCESSING_LEASE = timedelta(minutes=5)


class PaymentLinkWebhookError(RuntimeError):
    """Raised when a Payment Link webhook event is not eligible for fulfillment."""


class PaymentLinkDeliveryError(PaymentLinkWebhookError):
    """Raised when an eligible event cannot be delivered to Resend."""


@dataclass(frozen=True)
class PaymentLinkWebhookResult:
    """Outcome of Payment Link webhook processing."""

    duplicate: bool
    handled: bool
    email_sent: bool


def _value(source: object, key: str) -> Any:
    if isinstance(source, dict):
        return source.get(key)
    return getattr(source, key, None)


def _string(source: object, key: str) -> str | None:
    value = _value(source, key)
    return value if isinstance(value, str) and value else None


def _price_ids_from_line_items(line_items: object) -> tuple[set[str], bool]:
    items = _value(line_items, "data")
    if not isinstance(items, list):
        return set(), False

    price_ids: set[str] = set()
    for line_item in items:
        price = _value(line_item, "price")
        if isinstance(price, str) and price:
            price_ids.add(price)
            continue
        price_id = _string(price, "id")
        if price_id:
            price_ids.add(price_id)
    return price_ids, _value(line_items, "has_more") is True


def _payment_link_price_id(checkout: dict[str, Any]) -> str:
    """Read the sole valid Price ID, retrieving line items when Stripe omits them."""
    session_id = _string(checkout, "id")
    if not session_id:
        raise PaymentLinkWebhookError("Stripe Checkout Session is missing an ID")

    price_ids, has_more = _price_ids_from_line_items(_value(checkout, "line_items"))
    if not price_ids:
        stripe_secret_key = os.environ.get("STRIPE_SECRET_KEY")
        if not stripe_secret_key:
            raise PaymentLinkWebhookError("Stripe Price validation is unavailable")
        try:
            stripe.api_key = stripe_secret_key
            line_items = stripe.checkout.Session.list_line_items(session_id, limit=100)
        except stripe.error.StripeError as error:
            raise PaymentLinkWebhookError(
                "Stripe Checkout line items could not be verified"
            ) from error
        price_ids, has_more = _price_ids_from_line_items(line_items)

    if has_more:
        raise PaymentLinkWebhookError(
            "Stripe Checkout line items require additional verification"
        )
    if len(price_ids) != 1:
        raise PaymentLinkWebhookError("Stripe Checkout must contain one Price ID")
    price_id = next(iter(price_ids))
    if price_id not in PAYMENT_LINK_PRICE_IDS:
        raise PaymentLinkWebhookError("Stripe Checkout Price ID is not approved")
    return price_id


def _customer_email(checkout: dict[str, Any]) -> str | None:
    customer_details = _value(checkout, "customer_details")
    email = _string(customer_details, "email")
    if email is None:
        email = _string(checkout, "customer_email")
    return email.strip() if email else None


def _reserve_delivery(
    database: Database,
    *,
    event_id: str,
    session_id: str,
    price_id: str,
    customer_email: str,
) -> bool:
    """Reserve one event/session for delivery before contacting Resend."""
    with database.session_factory() as database_session:
        existing_event = database_session.get(StripePaymentLinkDelivery, event_id)
        if existing_event is not None:
            updated_at = existing_event.updated_at
            if updated_at is not None and updated_at.tzinfo is None:
                updated_at = updated_at.replace(tzinfo=timezone.utc)
            processing_is_stale = (
                existing_event.status == "processing"
                and (
                    updated_at is None
                    or updated_at < datetime.now(timezone.utc) - DELIVERY_PROCESSING_LEASE
                )
            )
            if existing_event.status == "failed" or processing_is_stale:
                existing_event.status = "processing"
                database_session.commit()
                return True
            return False

        existing_session = database_session.scalar(
            select(StripePaymentLinkDelivery).where(
                StripePaymentLinkDelivery.stripe_session_id == session_id
            )
        )
        if existing_session is not None:
            return False

        database_session.add(
            StripePaymentLinkDelivery(
                stripe_event_id=event_id,
                stripe_session_id=session_id,
                stripe_price_id=price_id,
                customer_email=customer_email,
                status="processing",
            )
        )
        try:
            database_session.commit()
        except IntegrityError:
            database_session.rollback()
            return False
    return True


def _mark_delivery(
    database: Database,
    *,
    event_id: str,
    status: str,
    resend_email_id: str | None = None,
    error_message: str | None = None,
) -> None:
    with database.session_factory() as database_session:
        delivery = database_session.get(StripePaymentLinkDelivery, event_id)
        if delivery is None:
            raise PaymentLinkWebhookError("Payment Link delivery reservation is missing")
        delivery.status = status
        delivery.resend_email_id = resend_email_id
        delivery.error_message = error_message
        database_session.commit()


def process_payment_link_webhook(
    database: Database,
    event: dict[str, Any],
) -> PaymentLinkWebhookResult:
    """Validate a direct Payment Link purchase and send one confirmation email."""
    event_id = event.get("id")
    event_type = event.get("type")
    if not isinstance(event_id, str) or not event_id:
        raise PaymentLinkWebhookError("Stripe webhook event is missing an ID")
    if event_type != "checkout.session.completed":
        return PaymentLinkWebhookResult(
            duplicate=False,
            handled=False,
            email_sent=False,
        )

    event_data = event.get("data")
    checkout = event_data.get("object") if isinstance(event_data, dict) else None
    if not isinstance(checkout, dict):
        raise PaymentLinkWebhookError("Stripe Checkout event is malformed")
    if _string(checkout, "payment_status") != "paid":
        logger.info("Ignoring Payment Link webhook because payment is not paid")
        return PaymentLinkWebhookResult(
            duplicate=False,
            handled=False,
            email_sent=False,
        )
    if _string(checkout, "payment_link") is None:
        logger.info("Ignoring Checkout Session without a Stripe Payment Link")
        return PaymentLinkWebhookResult(
            duplicate=False,
            handled=False,
            email_sent=False,
        )

    customer_email = _customer_email(checkout)
    if customer_email is None:
        logger.warning("Ignoring paid Payment Link webhook without customer email")
        return PaymentLinkWebhookResult(
            duplicate=False,
            handled=False,
            email_sent=False,
        )

    session_id = _string(checkout, "id")
    if not session_id:
        raise PaymentLinkWebhookError("Stripe Checkout Session is missing an ID")
    price_id = _payment_link_price_id(checkout)
    if not _reserve_delivery(
        database,
        event_id=event_id,
        session_id=session_id,
        price_id=price_id,
        customer_email=customer_email,
    ):
        return PaymentLinkWebhookResult(
            duplicate=True,
            handled=False,
            email_sent=False,
        )

    try:
        resend_email_id = send_purchase_confirmation(
            customer_email,
            idempotency_key=f"stripe-payment-link:{session_id}",
        )
    except ResendPurchaseEmailError as error:
        _mark_delivery(
            database,
            event_id=event_id,
            status="failed",
            error_message=str(error)[:1024],
        )
        raise PaymentLinkDeliveryError(
            "Purchase confirmation email could not be sent"
        ) from error

    _mark_delivery(
        database,
        event_id=event_id,
        status="sent",
        resend_email_id=resend_email_id,
    )
    return PaymentLinkWebhookResult(
        duplicate=False,
        handled=True,
        email_sent=True,
    )