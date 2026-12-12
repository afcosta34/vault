"""Public website routes."""

from flask import Flask, current_app, send_from_directory


def register_main_routes(app: Flask) -> None:
    """Register routes that serve the existing frontend."""

    @app.get("/")
    def index():
        return send_from_directory(current_app.root_path, "index.html")