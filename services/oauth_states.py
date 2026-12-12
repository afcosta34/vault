"""Helpers for short-lived OAuth state records."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from models import OAuthState


DEFAULT_STATE_TTL_SECONDS = 600


def create_oauth_state(
    session: Session,
    session_context: dict[str, Any],
    ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS,
) -> OAuthState:
    """Persist a cryptographically random, short-lived OAuth state."""
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")

    oauth_state = OAuthState(
        state=secrets.token_urlsafe(32),
        session_context=session_context,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds),
    )
    session.add(oauth_state)
    return oauth_state