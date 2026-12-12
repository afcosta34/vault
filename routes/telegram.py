"""Telegram OIDC authentication routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from flask import (
    Flask,
    current_app,
    jsonify,
    redirect,
    request,
    session,
    url_for,
)
from sqlalchemy import select

from models import OAuthState, User
from services.products import InvalidProduct, get_product
from services.oauth_states import create_oauth_state
from services.stripe_checkout import StripeCheckoutError, create_checkout_session_for_user
from services.telegram_oidc import (
    TelegramOIDCError,
    build_authorization_url,
    create_nonce,
    create_pkce_pair,
    exchange_code_for_tokens,
    get_telegram_config,
    telegram_user_id_from_claims,
    validate_id_token,
)
from routes.stripe import checkout_return_urls


def _safe_return_path(value: str | None) -> str:
    """Allow only local paths as post-login destinations."""
    if not value:
        return "/"
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or value.startswith("//"):
        return "/"
    return value


def _error_response(message: str, status: int):
    """Return a stable public error without exposing provider details."""
    return jsonify(error=message), status


def _user_payload(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "telegram_user_id": user.telegram_user_id,
        "telegram_username": user.telegram_username,
    }


def register_telegram_routes(app: Flask) -> None:
    """Register Telegram login, session introspection, and logout routes."""

    @app.get("/auth/telegram/start")
    def telegram_start():
        try:
            product = get_product(request.args.get("product"))
        except InvalidProduct:
            return _error_response("product_invalid", 400)

        try:
            config = get_telegram_config()
        except TelegramOIDCError:
            current_app.logger.error("Telegram OIDC is not configured")
            return _error_response("telegram_login_unavailable", 503)

        code_verifier, code_challenge = create_pkce_pair()
        nonce = create_nonce()
        return_to = _safe_return_path(request.args.get("next"))
        database = current_app.extensions["database"]

        with database.session_factory() as database_session:
            oauth_state = create_oauth_state(
                database_session,
                {
                    "provider": "telegram",
                    "code_verifier": code_verifier,
                    "nonce": nonce,
                    "return_to": return_to,
                    "product": product.key,
                },
            )
            database_session.commit()

        authorization_url = build_authorization_url(
            config,
            state=oauth_state.state,
            nonce=nonce,
            code_challenge=code_challenge,
        )
        return redirect(authorization_url)

    @app.get("/auth/telegram/callback")
    def telegram_callback():
        provider_error = request.args.get("error")
        if provider_error:
            return _error_response("telegram_login_cancelled", 400)

        code = request.args.get("code")
        state_value = request.args.get("state")
        if not code or not state_value:
            return _error_response("telegram_callback_invalid", 400)

        database = current_app.extensions["database"]
        with database.session_factory() as database_session:
            oauth_state = database_session.get(OAuthState, state_value)
            if oauth_state is None:
                return _error_response("telegram_state_invalid", 400)

            if oauth_state.expires_at <= datetime.now(timezone.utc):
                database_session.delete(oauth_state)
                database_session.commit()
                return _error_response("telegram_state_expired", 400)

            context = dict(oauth_state.session_context or {})
            if context.get("provider") != "telegram":
                database_session.delete(oauth_state)
                database_session.commit()
                return _error_response("telegram_state_invalid", 400)

            code_verifier = context.get("code_verifier")
            nonce = context.get("nonce")
            return_to = _safe_return_path(context.get("return_to"))
            try:
                product = get_product(context.get("product"))
            except InvalidProduct:
                database_session.delete(oauth_state)
                database_session.commit()
                return _error_response("telegram_state_invalid", 400)
            if not isinstance(code_verifier, str) or not isinstance(nonce, str):
                database_session.delete(oauth_state)
                database_session.commit()
                return _error_response("telegram_state_invalid", 400)

            # Consume state before leaving the request's transaction. This makes
            # the authorization code attempt one-time even if token exchange fails.
            database_session.delete(oauth_state)
            database_session.commit()

        try:
            config = get_telegram_config()
            token_response = exchange_code_for_tokens(
                config,
                code=code,
                code_verifier=code_verifier,
            )
            claims = validate_id_token(
                config,
                id_token=token_response["id_token"],
                expected_nonce=nonce,
            )
            telegram_user_id = telegram_user_id_from_claims(claims)
        except TelegramOIDCError:
            current_app.logger.warning("Telegram OIDC authentication failed")
            return _error_response("telegram_authentication_failed", 502)

        username = claims.get("preferred_username")
        if not isinstance(username, str):
            username = None
        elif len(username) > 255:
            username = username[:255]

        with database.session_factory() as database_session:
            user = database_session.scalar(
                select(User).where(User.telegram_user_id == telegram_user_id)
            )
            if user is None:
                user = User(
                    telegram_user_id=telegram_user_id,
                    telegram_username=username,
                )
                database_session.add(user)
            else:
                user.telegram_username = username
            database_session.commit()
            local_user_id = user.id

        # Only the local user ID is placed in the signed Flask session. Telegram
        # access and ID tokens remain transient and are never stored.
        session.clear()
        session["user_id"] = local_user_id
        session["pending_product"] = product.key
        try:
            success_url, cancel_url = checkout_return_urls()
            checkout = create_checkout_session_for_user(
                database,
                user_id=local_user_id,
                product_key=product.key,
                success_url=success_url,
                cancel_url=cancel_url,
            )
        except StripeCheckoutError:
            current_app.logger.warning("Stripe Checkout could not start after Telegram login")
            return _error_response("checkout_unavailable", 503)
        return redirect(checkout.url, code=303)

    @app.get("/auth/telegram/ready")
    def telegram_ready():
        """Continue legacy post-login links into server-created Stripe Checkout."""
        if not isinstance(session.get("user_id"), int):
            return _error_response("telegram_authentication_required", 401)
        product_key = session.get("pending_product")
        if not isinstance(product_key, str):
            return _error_response("product_unavailable", 409)
        try:
            success_url, cancel_url = checkout_return_urls()
            checkout = create_checkout_session_for_user(
                current_app.extensions["database"],
                user_id=session["user_id"],
                product_key=product_key,
                success_url=success_url,
                cancel_url=cancel_url,
            )
        except StripeCheckoutError:
            current_app.logger.warning("Stripe Checkout could not resume after Telegram login")
            return _error_response("checkout_unavailable", 503)
        return redirect(checkout.url, code=303)

    @app.get("/api/auth/me")
    def auth_me():
        """Expose the minimal local session state for a future frontend."""
        local_user_id = session.get("user_id")
        if not isinstance(local_user_id, int):
            return jsonify(authenticated=False)

        database = current_app.extensions["database"]
        with database.session_factory() as database_session:
            user = database_session.get(User, local_user_id)
            if user is None:
                session.clear()
                return jsonify(authenticated=False)
            return jsonify(authenticated=True, user=_user_payload(user))

    @app.get("/auth/logout")
    def logout():
        """Clear the local Flask session without contacting Telegram."""
        return_to = _safe_return_path(request.args.get("next"))
        session.clear()
        return redirect(return_to)