"""Telegram OpenID Connect helpers.

This module contains the provider-specific protocol work for Telegram Login.
Tokens are exchanged and validated in memory only; they are never persisted.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import RSAAlgorithm


TELEGRAM_AUTHORIZATION_URL = "https://oauth.telegram.org/auth"
TELEGRAM_TOKEN_URL = "https://oauth.telegram.org/token"
TELEGRAM_JWKS_URL = "https://oauth.telegram.org/.well-known/jwks.json"
TELEGRAM_ISSUER = "https://oauth.telegram.org"
TELEGRAM_SCOPE = "openid profile"
HTTP_TIMEOUT_SECONDS = 10
MAX_TELEGRAM_COMPRESSED_RESPONSE_BYTES = 256 * 1024
MAX_TELEGRAM_DECOMPRESSED_RESPONSE_BYTES = 512 * 1024
RESPONSE_READ_CHUNK_BYTES = 16 * 1024


class TelegramOIDCError(RuntimeError):
    """Raised when Telegram OIDC configuration or protocol validation fails."""


def _read_limited(stream: Any, maximum_bytes: int) -> bytes:
    """Read a stream in bounded chunks to protect the web worker's memory."""
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        chunk = stream.read(RESPONSE_READ_CHUNK_BYTES)
        if not chunk:
            return b"".join(chunks)
        total_bytes += len(chunk)
        if total_bytes > maximum_bytes:
            raise TelegramOIDCError("Telegram response exceeded the allowed size")
        chunks.append(chunk)


def _read_json_response(response: Any) -> Any:
    """Read bounded JSON from Telegram, including bounded gzip decoding."""
    compressed_payload = _read_limited(
        response,
        MAX_TELEGRAM_COMPRESSED_RESPONSE_BYTES,
    )
    content_encoding = response.headers.get("Content-Encoding", "").lower().strip()
    if content_encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(compressed_payload)) as gzip_stream:
                payload = _read_limited(
                    gzip_stream,
                    MAX_TELEGRAM_DECOMPRESSED_RESPONSE_BYTES,
                )
        except (EOFError, OSError) as exc:
            raise TelegramOIDCError("Telegram returned invalid compressed JSON") from exc
    else:
        payload = compressed_payload
    return json.loads(payload)


@dataclass(frozen=True)
class TelegramOIDCConfig:
    """Runtime configuration for the Telegram OIDC client."""

    client_id: str
    client_secret: str
    redirect_uri: str


def get_telegram_config() -> TelegramOIDCConfig:
    """Read required Telegram OIDC settings without providing fallbacks."""
    names = (
        "TELEGRAM_OIDC_CLIENT_ID",
        "TELEGRAM_OIDC_CLIENT_SECRET",
        "TELEGRAM_OIDC_REDIRECT_URI",
    )
    values = {name: os.environ.get(name, "").strip() for name in names}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise TelegramOIDCError(
            "Missing Telegram OIDC configuration: " + ", ".join(missing)
        )

    return TelegramOIDCConfig(
        client_id=values["TELEGRAM_OIDC_CLIENT_ID"],
        client_secret=values["TELEGRAM_OIDC_CLIENT_SECRET"],
        redirect_uri=values["TELEGRAM_OIDC_REDIRECT_URI"],
    )


def create_pkce_pair() -> tuple[str, str]:
    """Create a high-entropy PKCE verifier and its S256 challenge."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def create_nonce() -> str:
    """Create a cryptographically random OIDC nonce."""
    return secrets.token_urlsafe(32)


def build_authorization_url(
    config: TelegramOIDCConfig,
    *,
    state: str,
    nonce: str,
    code_challenge: str,
) -> str:
    """Build the Telegram authorization URL for one login attempt."""
    query = urlencode(
        {
            "client_id": config.client_id,
            "redirect_uri": config.redirect_uri,
            "response_type": "code",
            "scope": TELEGRAM_SCOPE,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{TELEGRAM_AUTHORIZATION_URL}?{query}"


def exchange_code_for_tokens(
    config: TelegramOIDCConfig,
    *,
    code: str,
    code_verifier: str,
) -> dict[str, Any]:
    """Exchange an authorization code with Telegram over a server-side request."""
    body = urlencode(
        {
            "client_id": config.client_id,
            "client_secret": config.client_secret,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": config.redirect_uri,
            "code_verifier": code_verifier,
        }
    ).encode("utf-8")
    request = Request(
        TELEGRAM_TOKEN_URL,
        data=body,
        headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            payload = _read_json_response(response)
    except (
        HTTPError,
        URLError,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        raise TelegramOIDCError("Telegram token exchange failed") from exc

    if not isinstance(payload, dict):
        raise TelegramOIDCError("Telegram returned an invalid token response")
    if payload.get("error"):
        raise TelegramOIDCError("Telegram rejected the authorization code")
    if not isinstance(payload.get("id_token"), str):
        raise TelegramOIDCError("Telegram token response did not include an id_token")
    return payload


def _fetch_jwks() -> dict[str, Any]:
    """Fetch Telegram's public signing keys without sending application secrets."""
    request = Request(
        TELEGRAM_JWKS_URL,
        headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    try:
        with urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            payload = _read_json_response(response)
    except (
        HTTPError,
        URLError,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        raise TelegramOIDCError("Unable to fetch Telegram signing keys") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
        raise TelegramOIDCError("Telegram returned invalid signing keys")
    return payload


def validate_id_token(
    config: TelegramOIDCConfig,
    *,
    id_token: str,
    expected_nonce: str,
) -> dict[str, Any]:
    """Validate Telegram's signed OIDC ID token and return its claims."""
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise TelegramOIDCError("Telegram returned an invalid id_token") from exc

    if header.get("alg") != "RS256":
        raise TelegramOIDCError("Telegram id_token used an unsupported algorithm")
    key_id = header.get("kid")
    if not isinstance(key_id, str) or not key_id:
        raise TelegramOIDCError("Telegram id_token did not identify a signing key")

    jwks = _fetch_jwks()
    jwk = next(
        (
            key
            for key in jwks["keys"]
            if isinstance(key, dict) and key.get("kid") == key_id
        ),
        None,
    )
    if not isinstance(jwk, dict):
        raise TelegramOIDCError("Telegram signing key was not found")

    try:
        signing_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
        if not isinstance(signing_key, RSAPublicKey):
            raise TelegramOIDCError("Telegram signing key was not RSA")
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=["RS256"],
            audience=config.client_id,
            issuer=TELEGRAM_ISSUER,
            options={"require": ["iss", "aud", "exp", "iat", "sub"]},
        )
    except TelegramOIDCError:
        raise
    except (ValueError, TypeError, jwt.InvalidTokenError) as exc:
        raise TelegramOIDCError("Telegram id_token validation failed") from exc

    if claims.get("nonce") != expected_nonce:
        raise TelegramOIDCError("Telegram id_token nonce did not match")
    if "id" not in claims:
        raise TelegramOIDCError("Telegram id_token did not include a user id")
    return claims


def telegram_user_id_from_claims(claims: dict[str, Any]) -> int:
    """Extract Telegram's stable numeric user ID from validated claims."""
    raw_id = claims.get("id")
    try:
        user_id = int(raw_id)
    except (TypeError, ValueError) as exc:
        raise TelegramOIDCError("Telegram user id was invalid") from exc
    if user_id <= 0:
        raise TelegramOIDCError("Telegram user id was invalid")
    return user_id