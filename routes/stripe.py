"""Stripe Checkout and webhook routes."""

from __future__ import annotations

import os
from urllib.parse import urlsplit

from flask import Flask, current_app, jsonify, redirect, request, session, url_for

from services.stripe_checkout import (
    StripeCheckoutError,
    create_checkout_session_for_user,
)
from services.payment_link_webhook import (
    PaymentLinkDeliveryError,
    PaymentLinkWebhookError,
    process_payment_link_webhook,
)
from services.stripe_webhook import (
    StripeWebhookError,
    StripeWebhookSignatureError,
    process_stripe_webhook,
    verify_payment_link_webhook,
    verify_stripe_webhook,
)


def _error_response(message: str, status: int):
    return jsonify(error=message), status


def _public_site_url() -> str:
    """Read the trusted public base URL used for Stripe return URLs."""
    app_base_url = os.environ.get("APP_BASE_URL", "").strip()
    parsed = urlsplit(app_base_url)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise StripeCheckoutError("Checkout return URLs are unavailable")
    return f"{parsed.scheme}://{parsed.netloc}"


def checkout_return_urls() -> tuple[str, str]:
    """Build Stripe return URLs without trusting browser supplied hosts."""
    site_url = _public_site_url()
    success_url = (
        f"{site_url}{url_for('stripe_checkout_success')}"
        "?session_id={CHECKOUT_SESSION_ID}"
    )
    cancel_url = f"{site_url}{url_for('stripe_checkout_cancel')}"
    return success_url, cancel_url


def create_checkout_for_authenticated_session():
    """Create checkout from trusted Flask session state and return its URL."""
    user_id = session.get("user_id")
    product_key = session.get("pending_product")
    if not isinstance(user_id, int):
        raise StripeCheckoutError("Telegram authentication is required")
    if not isinstance(product_key, str):
        raise StripeCheckoutError("The selected product is unavailable")

    success_url, cancel_url = checkout_return_urls()
    database = current_app.extensions["database"]
    return create_checkout_session_for_user(
        database,
        user_id=user_id,
        product_key=product_key,
        success_url=success_url,
        cancel_url=cancel_url,
    )


def register_stripe_routes(app: Flask) -> None:
    """Register server-side Checkout and verified webhook endpoints."""

    @app.post("/api/checkout/create")
    def create_checkout():
        try:
            checkout = create_checkout_for_authenticated_session()
        except StripeCheckoutError:
            current_app.logger.warning("Stripe Checkout creation was rejected")
            return _error_response("checkout_unavailable", 409)
        return jsonify(checkout_session_id=checkout.stripe_session_id, url=checkout.url), 201

    @app.get("/checkout/success")
    def stripe_checkout_success():
        return (
            "<!doctype html><title>Payment submitted</title>"
            "<h1>Payment submitted</h1>"
            "<p>Payment confirmation is handled securely by Stripe.</p>"
            '<p><a href="/">Return to Vault Library</a></p>'
        )

    @app.get("/checkout/cancel")
    def stripe_checkout_cancel():
        return (
            "<!doctype html><title>Checkout cancelled</title>"
            "<h1>Checkout cancelled</h1>"
            "<p>No payment has been confirmed.</p>"
            '<p><a href="/">Return to Vault Library</a></p>'
        )

    @app.post("/api/stripe/webhook")
    def stripe_webhook():
        signature = request.headers.get("Stripe-Signature")
        if not signature:
            return _error_response("stripe_signature_missing", 400)
        try:
            event = verify_stripe_webhook(request.get_data(cache=False), signature)
            result = process_stripe_webhook(current_app.extensions["database"], event)
        except StripeWebhookSignatureError:
            return _error_response("stripe_signature_invalid", 400)
        except StripeWebhookError:
            current_app.logger.warning("Stripe webhook was rejected")
            return _error_response("stripe_webhook_invalid", 400)
        return jsonify(received=True, duplicate=result.duplicate, handled=result.handled)

    @app.post("/api/stripe/payment-link-webhook")
    def payment_link_webhook():
        signature = request.headers.get("Stripe-Signature")
        if not signature:
            return _error_response("stripe_signature_missing", 400)
        try:
            event = verify_payment_link_webhook(request.get_data(cache=False), signature)
            result = process_payment_link_webhook(
                current_app.extensions["database"],
                event,
            )
        except StripeWebhookSignatureError:
            return _error_response("stripe_signature_invalid", 400)
        except PaymentLinkDeliveryError:
            current_app.logger.error("Payment Link confirmation email could not be sent")
            return _error_response("payment_link_delivery_failed", 500)
        except PaymentLinkWebhookError:
            current_app.logger.warning("Payment Link webhook was rejected")
            return _error_response("payment_link_webhook_invalid", 400)
        return jsonify(
            received=True,
            duplicate=result.duplicate,
            handled=result.handled,
            email_sent=result.email_sent,
        )