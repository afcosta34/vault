"""Application health routes."""

from flask import Flask, current_app, jsonify
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError


def register_health_routes(app: Flask) -> None:
    """Register health and readiness checks."""

    @app.get("/api/health")
    def health():
        database = current_app.extensions["database"]
        try:
            with database.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except SQLAlchemyError:
            return jsonify(status="degraded", database="unavailable"), 503

        return jsonify(status="ok", database="connected")