"""Resend delivery for the existing Vault purchase confirmation template."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


RESEND_EMAIL_ENDPOINT = "https://api.resend.com/emails"
RESEND_SENDER = "noreply@thevaultpremium.com"
RESEND_USER_AGENT = "VaultAccess/1.0"
PURCHASE_TEMPLATE_ID = "vault-purchase-confirmation"
PURCHASE_ATTACHMENT_PATHS = (
    Path("attached_assets/1_06_monthly_teardown_1787786809109.pdf"),
    Path("attached_assets/0_tool_stack_1787786809108.xlsx"),
    Path("attached_assets/3_04_tool_stack_1787786809110.pdf"),
    Path("attached_assets/4_03_hook_vault_1787786809110.pdf"),
    Path("attached_assets/5_02_workflow_recipes_1787786809111.pdf"),
    Path("attached_assets/6_01_prompt_pack_1787786809111.pdf"),
    Path("attached_assets/2_05_caption_templates_1787786809109.pdf"),
)


class ResendPurchaseEmailError(RuntimeError):
    """Raised when Resend cannot accept a purchase confirmation email."""


def _resend_api_key() -> str:
    api_key = os.environ.get("RESEND_API_KEY")
    if not api_key:
        raise ResendPurchaseEmailError("Resend is not configured")
    return api_key


def _attachment_payloads() -> list[dict[str, str]]:
    attachments: list[dict[str, str]] = []
    for attachment_path in PURCHASE_ATTACHMENT_PATHS:
        if not attachment_path.is_file():
            raise ResendPurchaseEmailError(
                f"Required purchase attachment is unavailable: {attachment_path.name}"
            )
        attachments.append(
            {
                "filename": attachment_path.name,
                "content": base64.b64encode(attachment_path.read_bytes()).decode("ascii"),
            }
        )
    return attachments


def send_purchase_confirmation(
    recipient_email: str,
    *,
    idempotency_key: str,
) -> str:
    """Send the shared Resend purchase template with all seven source attachments."""
    recipient = recipient_email.strip()
    if not recipient:
        raise ResendPurchaseEmailError("Customer email is unavailable")

    payload = {
        "from": RESEND_SENDER,
        "to": [recipient],
        "template": {"id": PURCHASE_TEMPLATE_ID},
        "attachments": _attachment_payloads(),
    }
    request = Request(
        RESEND_EMAIL_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {_resend_api_key()}",
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
            "User-Agent": RESEND_USER_AGENT,
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            response_payload: Any = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as error:
        raise ResendPurchaseEmailError("Resend rejected the purchase email") from error

    email_id = response_payload.get("id") if isinstance(response_payload, dict) else None
    if not isinstance(email_id, str) or not email_id:
        raise ResendPurchaseEmailError("Resend returned an incomplete email response")
    return email_id