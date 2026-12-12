"""Local smoke tests for the Flask foundation."""

from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
import gzip
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import unittest
from uuid import uuid4
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import inspect
from sqlalchemy import select

from app import app
from models import (
    OAuthState,
    StripeCheckoutSession,
    StripePaymentLinkDelivery,
    StripeWebhookEvent,
    User,
)
from services.database import _sqlalchemy_url, initialize_database
from services.oauth_states import create_oauth_state
from services.products import PRODUCTS
from services.payment_link_webhook import process_payment_link_webhook
from services.resend_purchase_email import (
    PURCHASE_ATTACHMENT_PATHS,
    PURCHASE_TEMPLATE_ID,
    ResendPurchaseEmailError,
    RESEND_SENDER,
    RESEND_USER_AGENT,
    send_purchase_confirmation,
)
from services.stripe_checkout import CreatedCheckoutSession
from routes.stripe import checkout_return_urls
from services.stripe_webhook import verify_payment_link_webhook
from services.telegram_oidc import (
    MAX_TELEGRAM_DECOMPRESSED_RESPONSE_BYTES,
    TelegramOIDCConfig,
    TelegramOIDCError,
    _read_json_response,
    create_pkce_pair,
    validate_id_token,
)


class FlaskFoundationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = app.test_client()
        cls.database = app.extensions["database"]
        initialize_database(cls.database.engine)

    @classmethod
    def tearDownClass(cls):
        cls.database.engine.dispose()

    def test_homepage_serves_existing_frontend(self):
        response = self.client.get("/")

        try:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"Leaks Zone", response.data)
        finally:
            response.close()

    def test_health_reports_database_connection(self):
        response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "database": "connected",
            "status": "ok",
        })

    def test_initial_tables_exist(self):
        tables = inspect(self.database.engine).get_table_names()

        self.assertIn("users", tables)
        self.assertIn("oauth_states", tables)
        self.assertIn("stripe_checkout_sessions", tables)
        self.assertIn("stripe_payment_link_deliveries", tables)
        self.assertIn("stripe_webhook_events", tables)

    def test_oauth_state_is_random_and_short_lived(self):
        with self.database.session_factory() as session:
            first = create_oauth_state(session, {"return_to": "/"})
            second = create_oauth_state(session, {"return_to": "/"})

            self.assertNotEqual(first.state, second.state)
            self.assertGreater(first.expires_at, datetime.now(timezone.utc))
            session.rollback()

    def test_database_url_rejects_non_postgres_dialects(self):
        with self.assertRaises(RuntimeError):
            _sqlalchemy_url("sqlite:///local.db")

    def test_pkce_pair_uses_s256(self):
        verifier, challenge = create_pkce_pair()

        import base64
        import hashlib

        expected = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        self.assertGreaterEqual(len(verifier), 43)
        self.assertEqual(challenge, expected)

    def test_telegram_oidc_reads_gzip_json_responses(self):
        class GzipResponse:
            headers = {"Content-Encoding": "gzip"}

            def __init__(self, payload: bytes):
                self.stream = io.BytesIO(payload)

            def read(self, size: int = -1) -> bytes:
                return self.stream.read(size)

        self.assertEqual(
            _read_json_response(GzipResponse(gzip.compress(b'{"keys": []}'))),
            {"keys": []},
        )

    def test_telegram_oidc_rejects_an_expanding_gzip_response(self):
        class GzipResponse:
            headers = {"Content-Encoding": "gzip"}

            def __init__(self, payload: bytes):
                self.stream = io.BytesIO(payload)

            def read(self, size: int = -1) -> bytes:
                return self.stream.read(size)

        expanding_payload = gzip.compress(
            b"x" * (MAX_TELEGRAM_DECOMPRESSED_RESPONSE_BYTES + 1)
        )
        with self.assertRaises(TelegramOIDCError):
            _read_json_response(GzipResponse(expanding_payload))

    @patch("services.telegram_oidc._fetch_jwks")
    def test_id_token_validation_checks_telegram_signature_and_claims(self, fetch_jwks_mock):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
        public_jwk["kid"] = "test-key"
        fetch_jwks_mock.return_value = {"keys": [public_jwk]}
        config = TelegramOIDCConfig(
            client_id="test-client-id",
            client_secret="not-used-in-validation",
            redirect_uri="https://example.test/auth/telegram/callback",
        )
        token = jwt.encode(
            {
                "iss": "https://oauth.telegram.org",
                "aud": config.client_id,
                "sub": "123456",
                "id": 123456,
                "nonce": "expected-nonce",
                "iat": datetime.now(timezone.utc),
                "exp": datetime.now(timezone.utc).timestamp() + 300,
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

        claims = validate_id_token(
            config,
            id_token=token,
            expected_nonce="expected-nonce",
        )

        self.assertEqual(claims["id"], 123456)

    @patch.dict(
        os.environ,
        {
            "TELEGRAM_OIDC_REDIRECT_URI": (
                "https://www.vaultaccess.store/auth/telegram/callback"
            )
        },
    )
    def test_telegram_start_creates_state_and_redirects(self):
        response = self.client.get(
            "/auth/telegram/start?product=weekly&next=https://evil.example"
        )

        self.assertEqual(response.status_code, 302)
        location = response.headers["Location"]
        query = parse_qs(urlsplit(location).query)
        self.assertEqual(
            query["redirect_uri"][0],
            "https://www.vaultaccess.store/auth/telegram/callback",
        )
        self.assertEqual(query["scope"][0], "openid profile")
        self.assertEqual(query["code_challenge_method"][0], "S256")
        self.assertNotIn("evil.example", location)

        state_value = query["state"][0]
        with self.database.session_factory() as database_session:
            oauth_state = database_session.get(OAuthState, state_value)
            self.assertIsNotNone(oauth_state)
            self.assertEqual(oauth_state.session_context["provider"], "telegram")
            self.assertEqual(oauth_state.session_context["product"], "weekly")
            database_session.delete(oauth_state)
            database_session.commit()

    def test_telegram_start_rejects_unknown_product(self):
        response = self.client.get("/auth/telegram/start?product=not-a-product")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "product_invalid"})

    @patch("routes.telegram.create_checkout_session_for_user")
    @patch("routes.telegram.validate_id_token")
    @patch("routes.telegram.exchange_code_for_tokens")
    @patch.dict(
        os.environ,
        {"APP_BASE_URL": "https://www.vaultaccess.store"},
    )
    def test_telegram_callback_redirects_to_checkout_and_preserves_each_product(
        self,
        exchange_code_for_tokens_mock,
        validate_id_token_mock,
        create_checkout_session_mock,
    ):
        exchange_code_for_tokens_mock.return_value = {
            "id_token": "test-id-token",
            "access_token": "transient-access-token",
        }
        validate_id_token_mock.return_value = {
            "id": 987654321,
            "sub": "987654321",
            "preferred_username": "vault_user",
        }

        products = {
            "weekly": "Weekly",
            "monthly": "Monthly",
            "lifetime": "Lifetime",
            "model_access": "Model Access",
        }
        for product_key, product_label in products.items():
            with self.subTest(product=product_key):
                create_checkout_session_mock.return_value = CreatedCheckoutSession(
                    stripe_session_id=f"cs_callback_{product_key}",
                    url=f"https://checkout.stripe.test/{product_key}",
                )
                start_response = self.client.get(
                    f"/auth/telegram/start?product={product_key}"
                )
                query = parse_qs(urlsplit(start_response.headers["Location"]).query)
                state_value = query["state"][0]

                callback_response = self.client.get(
                    f"/auth/telegram/callback?code=test-code&state={state_value}"
                )

                self.assertEqual(callback_response.status_code, 303)
                self.assertEqual(
                    callback_response.headers["Location"],
                    f"https://checkout.stripe.test/{product_key}",
                )

                with self.client.session_transaction() as flask_session:
                    self.assertEqual(flask_session["pending_product"], product_key)

                checkout_call = create_checkout_session_mock.call_args
                self.assertEqual(checkout_call.kwargs["user_id"], flask_session["user_id"])
                self.assertEqual(checkout_call.kwargs["product_key"], product_key)
                self.assertIn("/checkout/success", checkout_call.kwargs["success_url"])
                self.assertIn("/checkout/cancel", checkout_call.kwargs["cancel_url"])

                with self.database.session_factory() as database_session:
                    oauth_states = database_session.scalars(
                        select(OAuthState).where(OAuthState.state == state_value)
                    ).all()
                    self.assertEqual(oauth_states, [])

                self.assertEqual(product_label, PRODUCTS[product_key].label)

        self.assertEqual(validate_id_token_mock.call_count, len(products))
        self.assertEqual(exchange_code_for_tokens_mock.call_count, len(products))
        self.assertEqual(create_checkout_session_mock.call_count, len(products))

        with self.client.session_transaction() as flask_session:
            local_user_id = flask_session["user_id"]

        with self.database.session_factory() as database_session:
            user = database_session.get(User, local_user_id)
            self.assertIsNotNone(user)
            self.assertEqual(user.telegram_user_id, 987654321)
            self.assertEqual(user.telegram_username, "vault_user")
            self.assertEqual(
                self.client.get("/api/auth/me").get_json()["authenticated"],
                True,
            )

    @patch.dict(
        os.environ,
        {"APP_BASE_URL": "https://www.vaultaccess.store"},
    )
    def test_checkout_return_urls_use_the_configured_production_domain(self):
        with app.test_request_context():
            success_url, cancel_url = checkout_return_urls()

        self.assertEqual(
            success_url,
            (
                "https://www.vaultaccess.store/checkout/success"
                "?session_id={CHECKOUT_SESSION_ID}"
            ),
        )
        self.assertEqual(
            cancel_url,
            "https://www.vaultaccess.store/checkout/cancel",
        )

    def test_all_model_access_buttons_use_the_shared_model_access_product(self):
        class ModelCardPurchaseParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.div_depth = 0
                self.model_card_depths: list[int] = []
                self.products: list[str | None] = []

            def handle_starttag(self, tag, attrs):
                attributes = dict(attrs)
                if tag == "div":
                    self.div_depth += 1
                    classes = attributes.get("class", "").split()
                    if "model-card" in classes:
                        self.model_card_depths.append(self.div_depth)
                elif tag == "a" and self.model_card_depths:
                    self.products.append(attributes.get("data-purchase-product"))

            def handle_endtag(self, tag):
                if tag == "div":
                    if self.model_card_depths and self.model_card_depths[-1] == self.div_depth:
                        self.model_card_depths.pop()
                    self.div_depth -= 1

        parser = ModelCardPurchaseParser()
        parser.feed(Path("index.html").read_text(encoding="utf-8"))

        self.assertEqual(len(parser.products), 48)
        self.assertEqual(parser.products, ["model_access"] * 48)

    def test_purchase_ctas_open_stripe_payment_links_without_telegram_handler(self):
        page = Path("index.html").read_text(encoding="utf-8")

        self.assertIn("const purchaseCheckoutUrls = Object.freeze({", page)
        self.assertIn(
            "https://buy.stripe.com/9B628s6zYfpD3Eo0HE0oM00",
            page,
        )
        self.assertIn(
            "https://buy.stripe.com/14A5kEcYm2CR4Is0HE0oM01",
            page,
        )
        self.assertIn(
            "https://buy.stripe.com/3cI3cwf6ub9ncaU9ea0oM02",
            page,
        )
        self.assertIn(
            "https://buy.stripe.com/14A14o9Maa5jdeYaie0oM03",
            page,
        )
        self.assertIn(
            "document.querySelectorAll('a[data-purchase-product]').forEach",
            page,
        )
        self.assertNotIn("startTelegramPurchase", page)

    def _create_checkout_user(self, telegram_user_id: int) -> User:
        with self.database.session_factory() as database_session:
            existing_user = database_session.scalar(
                select(User).where(User.telegram_user_id == telegram_user_id)
            )
            if existing_user is not None:
                return existing_user
            user = User(
                telegram_user_id=telegram_user_id,
                telegram_username="checkout_test_user",
            )
            database_session.add(user)
            database_session.commit()
            return user

    def _payment_link_event(
        self,
        *,
        event_id: str,
        session_id: str,
        price_id: str = PRODUCTS["weekly"].stripe_price_id,
        payment_status: str = "paid",
        customer_details_email: str | None = "buyer@example.com",
        customer_email: str | None = None,
        payment_link: str | None = "plink_test",
    ) -> dict:
        customer_details: dict[str, str] = {}
        if customer_details_email is not None:
            customer_details["email"] = customer_details_email
        return {
            "id": event_id,
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": session_id,
                    "payment_status": payment_status,
                    "customer_details": customer_details,
                    "customer_email": customer_email,
                    "payment_link": payment_link,
                    "line_items": {"data": [{"price": {"id": price_id}}]},
                }
            },
        }

    @patch("services.stripe_checkout.stripe.checkout.Session.create")
    @patch.dict(
        os.environ,
        {"APP_BASE_URL": "https://www.vaultaccess.store"},
    )
    def test_checkout_uses_only_the_server_product_whitelist(
        self,
        stripe_session_create_mock,
    ):
        user = self._create_checkout_user(123_456_790)
        test_run_id = uuid4().hex
        expected_products = {
            "model_access": ("price_1U8kuJJonwhQYrsikbQMK47N", "subscription"),
            "weekly": ("price_1U8ksmJonwhQYrsiVKxMVoPe", "subscription"),
            "monthly": ("price_1U8ktTJonwhQYrsiS2uV5Jnw", "subscription"),
            "lifetime": ("price_1U8ku6JonwhQYrsi7fyVRS7T", "payment"),
        }

        for product_key, (price_id, mode) in expected_products.items():
            with self.subTest(product=product_key):
                stripe_session_create_mock.return_value = SimpleNamespace(
                    id=f"cs_{product_key}_{test_run_id}",
                    url=f"https://checkout.stripe.test/{product_key}",
                )
                with self.client.session_transaction() as flask_session:
                    flask_session["user_id"] = user.id
                    flask_session["pending_product"] = product_key

                response = self.client.post(
                    "/api/checkout/create",
                    json={"price_id": "price_attacker_controlled"},
                )

                self.assertEqual(response.status_code, 201)
                self.assertEqual(
                    response.get_json()["url"],
                    f"https://checkout.stripe.test/{product_key}",
                )
                create_arguments = stripe_session_create_mock.call_args.kwargs
                self.assertEqual(
                    create_arguments["line_items"],
                    [{"price": price_id, "quantity": 1}],
                )
                self.assertEqual(create_arguments["mode"], mode)
                self.assertNotIn("price_attacker_controlled", str(create_arguments))
                self.assertEqual(create_arguments["metadata"]["user_id"], str(user.id))
                self.assertEqual(
                    create_arguments["metadata"]["telegram_user_id"],
                    str(user.telegram_user_id),
                )
                self.assertEqual(create_arguments["metadata"]["product"], product_key)
                self.assertIn(
                    "{CHECKOUT_SESSION_ID}",
                    create_arguments["success_url"],
                )

                with self.database.session_factory() as database_session:
                    checkout = database_session.scalar(
                        select(StripeCheckoutSession).where(
                            StripeCheckoutSession.stripe_session_id
                            == f"cs_{product_key}_{test_run_id}"
                        )
                    )
                    self.assertIsNotNone(checkout)
                    self.assertEqual(checkout.user_id, user.id)
                    self.assertEqual(checkout.product, product_key)
                    self.assertEqual(checkout.stripe_price_id, price_id)
                    self.assertEqual(checkout.mode, mode)

    @patch("services.stripe_checkout.stripe.checkout.Session.create")
    def test_checkout_rejects_an_invalid_session_product(self, stripe_session_create_mock):
        user = self._create_checkout_user(123_456_791)
        with self.client.session_transaction() as flask_session:
            flask_session["user_id"] = user.id
            flask_session["pending_product"] = "not-a-product"

        response = self.client.post("/api/checkout/create")

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json(), {"error": "checkout_unavailable"})
        stripe_session_create_mock.assert_not_called()

    @patch("routes.stripe.verify_stripe_webhook")
    def test_completed_webhook_is_idempotent_and_links_telegram_user(
        self,
        verify_stripe_webhook_mock,
    ):
        user = self._create_checkout_user(123_456_792)
        test_run_id = uuid4().hex
        stripe_session_id = f"cs_webhook_{test_run_id}"
        stripe_event_id = f"evt_checkout_completed_{test_run_id}"
        stripe_customer_id = f"cus_{test_run_id}"
        stripe_subscription_id = f"sub_{test_run_id}"
        with self.database.session_factory() as database_session:
            database_session.add(
                StripeCheckoutSession(
                    stripe_session_id=stripe_session_id,
                    user_id=user.id,
                    product="weekly",
                    stripe_price_id=PRODUCTS["weekly"].stripe_price_id,
                    mode="subscription",
                    status="created",
                )
            )
            database_session.commit()

        verify_stripe_webhook_mock.return_value = {
            "id": stripe_event_id,
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": stripe_session_id,
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": stripe_customer_id,
                    "payment_intent": None,
                    "subscription": stripe_subscription_id,
                    "metadata": {
                        "user_id": str(user.id),
                        "telegram_user_id": str(user.telegram_user_id),
                        "product": "weekly",
                    },
                }
            },
        }

        first_response = self.client.post(
            "/api/stripe/webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )
        duplicate_response = self.client.post(
            "/api/stripe/webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(first_response.status_code, 200)
        self.assertEqual(
            first_response.get_json(),
            {"duplicate": False, "handled": True, "received": True},
        )
        self.assertEqual(duplicate_response.status_code, 200)
        self.assertEqual(
            duplicate_response.get_json(),
            {"duplicate": True, "handled": False, "received": True},
        )

        with self.database.session_factory() as database_session:
            checkout = database_session.scalar(
                select(StripeCheckoutSession).where(
                    StripeCheckoutSession.stripe_session_id == stripe_session_id
                )
            )
            self.assertIsNotNone(checkout)
            self.assertEqual(checkout.status, "paid")
            self.assertEqual(checkout.payment_status, "paid")
            self.assertEqual(checkout.stripe_customer_id, stripe_customer_id)
            self.assertEqual(checkout.stripe_subscription_id, stripe_subscription_id)
            webhook_events = database_session.scalars(
                select(StripeWebhookEvent).where(
                    StripeWebhookEvent.stripe_event_id == stripe_event_id
                )
            ).all()
            self.assertEqual(len(webhook_events), 1)

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch(
        "services.payment_link_webhook.send_purchase_confirmation",
        return_value="re_payment_link_test",
    )
    def test_each_approved_payment_link_sends_purchase_confirmation(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        product_keys = ("model_access", "weekly", "monthly", "lifetime")
        expected_recipients: list[str] = []
        for product_key in product_keys:
            with self.subTest(product=product_key):
                event_id = f"evt_{product_key}_{test_run_id}"
                session_id = f"cs_{product_key}_{test_run_id}"
                customer_details_email = (
                    None if product_key == "lifetime" else f"{product_key}@example.com"
                )
                customer_email = (
                    "lifetime-fallback@example.com"
                    if product_key == "lifetime"
                    else None
                )
                expected_recipient = customer_details_email or customer_email
                expected_recipients.append(expected_recipient)
                verify_stripe_webhook_mock.return_value = self._payment_link_event(
                    event_id=event_id,
                    session_id=session_id,
                    price_id=PRODUCTS[product_key].stripe_price_id,
                    customer_details_email=customer_details_email,
                    customer_email=customer_email,
                )

                response = self.client.post(
                    "/api/stripe/payment-link-webhook",
                    data=b"{}",
                    headers={"Stripe-Signature": "test-signature"},
                )

                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    response.get_json(),
                    {
                        "duplicate": False,
                        "email_sent": True,
                        "handled": True,
                        "received": True,
                    },
                )
                with self.database.session_factory() as database_session:
                    delivery = database_session.get(StripePaymentLinkDelivery, event_id)
                    self.assertIsNotNone(delivery)
                    self.assertEqual(delivery.status, "sent")
                    self.assertEqual(delivery.stripe_session_id, session_id)
                    self.assertEqual(
                        delivery.stripe_price_id,
                        PRODUCTS[product_key].stripe_price_id,
                    )
                    self.assertEqual(delivery.customer_email, expected_recipient)
                    self.assertEqual(delivery.resend_email_id, "re_payment_link_test")

        self.assertEqual(send_purchase_confirmation_mock.call_count, 4)
        self.assertEqual(
            [call.args[0] for call in send_purchase_confirmation_mock.call_args_list],
            expected_recipients,
        )

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch("services.payment_link_webhook.send_purchase_confirmation")
    def test_payment_link_rejects_invalid_price_without_sending_email(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=f"evt_invalid_price_{test_run_id}",
            session_id=f"cs_invalid_price_{test_run_id}",
            price_id="price_not_approved",
        )

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.get_json(),
            {"error": "payment_link_webhook_invalid"},
        )
        send_purchase_confirmation_mock.assert_not_called()

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch("services.payment_link_webhook.send_purchase_confirmation")
    def test_payment_link_ignores_unpaid_session_without_sending_email(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=f"evt_unpaid_{test_run_id}",
            session_id=f"cs_unpaid_{test_run_id}",
            payment_status="unpaid",
        )

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {
                "duplicate": False,
                "email_sent": False,
                "handled": False,
                "received": True,
            },
        )
        send_purchase_confirmation_mock.assert_not_called()

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch("services.payment_link_webhook.send_purchase_confirmation")
    def test_payment_link_ignores_missing_email_without_sending_email(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=f"evt_missing_email_{test_run_id}",
            session_id=f"cs_missing_email_{test_run_id}",
            customer_details_email=None,
            customer_email=None,
        )

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {
                "duplicate": False,
                "email_sent": False,
                "handled": False,
                "received": True,
            },
        )
        send_purchase_confirmation_mock.assert_not_called()

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch("services.payment_link_webhook.send_purchase_confirmation")
    def test_payment_link_endpoint_ignores_legacy_checkout_without_payment_link(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=f"evt_legacy_checkout_{test_run_id}",
            session_id=f"cs_legacy_checkout_{test_run_id}",
            payment_link=None,
        )

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {
                "duplicate": False,
                "email_sent": False,
                "handled": False,
                "received": True,
            },
        )
        send_purchase_confirmation_mock.assert_not_called()

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch("services.payment_link_webhook.send_purchase_confirmation")
    def test_payment_link_rejects_incomplete_line_item_list(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        event = self._payment_link_event(
            event_id=f"evt_paginated_{test_run_id}",
            session_id=f"cs_paginated_{test_run_id}",
        )
        event["data"]["object"]["line_items"]["has_more"] = True
        verify_stripe_webhook_mock.return_value = event

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.get_json(),
            {"error": "payment_link_webhook_invalid"},
        )
        send_purchase_confirmation_mock.assert_not_called()

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch(
        "services.payment_link_webhook.send_purchase_confirmation",
        return_value="re_duplicate_test",
    )
    def test_duplicate_payment_link_event_does_not_send_email_twice(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=f"evt_duplicate_{test_run_id}",
            session_id=f"cs_duplicate_{test_run_id}",
        )

        first_response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )
        duplicate_response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(first_response.status_code, 200)
        self.assertTrue(first_response.get_json()["email_sent"])
        self.assertEqual(duplicate_response.status_code, 200)
        self.assertEqual(
            duplicate_response.get_json(),
            {
                "duplicate": True,
                "email_sent": False,
                "handled": False,
                "received": True,
            },
        )
        send_purchase_confirmation_mock.assert_called_once()

    @patch(
        "services.payment_link_webhook.send_purchase_confirmation",
        return_value="re_concurrent_duplicate",
    )
    def test_simultaneous_duplicate_payment_link_delivery_sends_once(
        self,
        send_purchase_confirmation_mock,
    ):
        test_run_id = uuid4().hex
        event = self._payment_link_event(
            event_id=f"evt_concurrent_{test_run_id}",
            session_id=f"cs_concurrent_{test_run_id}",
        )

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(
                executor.map(
                    lambda _: process_payment_link_webhook(self.database, event),
                    range(2),
                )
            )

        self.assertEqual(
            sum(result.email_sent for result in results),
            1,
        )
        self.assertEqual(sum(result.duplicate for result in results), 1)
        send_purchase_confirmation_mock.assert_called_once()

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch(
        "services.payment_link_webhook.send_purchase_confirmation",
        side_effect=ResendPurchaseEmailError("Resend temporarily unavailable"),
    )
    def test_payment_link_records_delivery_error_for_safe_retry(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        event_id = f"evt_delivery_failure_{test_run_id}"
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=event_id,
            session_id=f"cs_delivery_failure_{test_run_id}",
        )

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.get_json(), {"error": "payment_link_delivery_failed"})
        send_purchase_confirmation_mock.assert_called_once()
        with self.database.session_factory() as database_session:
            delivery = database_session.get(StripePaymentLinkDelivery, event_id)
            self.assertEqual(delivery.status, "failed")
            self.assertEqual(delivery.error_message, "Resend temporarily unavailable")

    @patch("routes.stripe.verify_payment_link_webhook")
    @patch(
        "services.payment_link_webhook.send_purchase_confirmation",
        return_value="re_recovered_delivery",
    )
    def test_stale_payment_link_delivery_resumes_safely(
        self,
        send_purchase_confirmation_mock,
        verify_stripe_webhook_mock,
    ):
        test_run_id = uuid4().hex
        event_id = f"evt_stale_{test_run_id}"
        session_id = f"cs_stale_{test_run_id}"
        customer_email = "buyer@example.com"
        stale_time = datetime.now(timezone.utc) - timedelta(minutes=6)
        with self.database.session_factory() as database_session:
            database_session.add(
                StripePaymentLinkDelivery(
                    stripe_event_id=event_id,
                    stripe_session_id=session_id,
                    stripe_price_id=PRODUCTS["weekly"].stripe_price_id,
                    customer_email=customer_email,
                    status="processing",
                    created_at=stale_time,
                    updated_at=stale_time,
                )
            )
            database_session.commit()
        verify_stripe_webhook_mock.return_value = self._payment_link_event(
            event_id=event_id,
            session_id=session_id,
        )

        response = self.client.post(
            "/api/stripe/payment-link-webhook",
            data=b"{}",
            headers={"Stripe-Signature": "test-signature"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["email_sent"])
        send_purchase_confirmation_mock.assert_called_once_with(
            customer_email,
            idempotency_key=f"stripe-payment-link:{session_id}",
        )
        with self.database.session_factory() as database_session:
            delivery = database_session.get(StripePaymentLinkDelivery, event_id)
            self.assertEqual(delivery.status, "sent")
            self.assertEqual(delivery.resend_email_id, "re_recovered_delivery")

    def test_payment_link_webhook_rejects_invalid_signature(self):
        with patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_test"}):
            response = self.client.post(
                "/api/stripe/payment-link-webhook",
                data=b"invalid",
                headers={"Stripe-Signature": "invalid-signature"},
            )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "stripe_signature_invalid"})

    @patch("services.stripe_webhook.stripe.Webhook.construct_event")
    def test_payment_link_webhook_converts_stripe_event_object(
        self,
        construct_event_mock,
    ):
        event_payload = {
            "id": "evt_sdk_event",
            "type": "checkout.session.completed",
        }

        class StripeEventLike:
            def __iter__(self):
                raise TypeError("Stripe Event objects are not iterable")

            def to_dict(self):
                return event_payload

        construct_event_mock.return_value = StripeEventLike()

        with patch.dict(
            os.environ,
            {"STRIPE_PAYMENT_LINK_WEBHOOK_SECRET": "whsec_payment_link"},
        ):
            event = verify_payment_link_webhook(b"{}", "test-signature")

        self.assertEqual(event, event_payload)
        construct_event_mock.assert_called_once_with(
            b"{}",
            "test-signature",
            "whsec_payment_link",
        )

    @patch("services.resend_purchase_email.urlopen")
    def test_resend_purchase_email_uses_existing_template_and_seven_attachments(
        self,
        urlopen_mock,
    ):
        response = MagicMock()
        response.read.return_value = b'{"id":"re_template_test"}'
        urlopen_mock.return_value.__enter__.return_value = response

        with patch.dict(os.environ, {"RESEND_API_KEY": "re_test_key"}):
            email_id = send_purchase_confirmation(
                "buyer@example.com",
                idempotency_key="stripe-payment-link:cs_template_test",
            )

        self.assertEqual(email_id, "re_template_test")
        request = urlopen_mock.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["from"], RESEND_SENDER)
        self.assertEqual(payload["to"], ["buyer@example.com"])
        self.assertEqual(payload["template"], {"id": PURCHASE_TEMPLATE_ID})
        self.assertEqual(request.get_header("User-agent"), RESEND_USER_AGENT)
        self.assertEqual(
            [attachment["filename"] for attachment in payload["attachments"]],
            [attachment_path.name for attachment_path in PURCHASE_ATTACHMENT_PATHS],
        )
        self.assertEqual(len(payload["attachments"]), 7)
        self.assertTrue(all(attachment["content"] for attachment in payload["attachments"]))

    def test_webhook_rejects_invalid_signature(self):
        with patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_test"}):
            response = self.client.post(
                "/api/stripe/webhook",
                data=b"invalid",
                headers={"Stripe-Signature": "invalid-signature"},
            )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "stripe_signature_invalid"})

    def test_telegram_callback_rejects_unknown_state(self):
        response = self.client.get(
            "/auth/telegram/callback?code=test-code&state=not-a-real-state"
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {"error": "telegram_state_invalid"})


if __name__ == "__main__":
    unittest.main()