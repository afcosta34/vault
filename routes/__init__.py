"""Application route registration."""

from flask import Flask

from routes.health import register_health_routes
from routes.main import register_main_routes
from routes.stripe import register_stripe_routes
from routes.telegram import register_telegram_routes


def register_routes(app: Flask) -> None:
    """Register all route groups on the Flask application."""
    register_main_routes(app)
    register_health_routes(app)
    register_stripe_routes(app)
    register_telegram_routes(app)