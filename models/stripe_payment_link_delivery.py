"""Idempotency records for direct Stripe Payment Link email deliveries."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base


class StripePaymentLinkDelivery(Base):
    """One email delivery attempt associated with a Stripe Checkout Session."""

    __tablename__ = "stripe_payment_link_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "stripe_session_id",
            name="uq_stripe_payment_link_deliveries_session_id",
        ),
    )

    stripe_event_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    stripe_session_id: Mapped[str] = mapped_column(String(255), nullable=False)
    stripe_price_id: Mapped[str] = mapped_column(String(255), nullable=False)
    customer_email: Mapped[str] = mapped_column(String(320), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="processing")
    resend_email_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )