"""Application factory and common HTTP settings."""

import os
import re
import secrets
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash

from . import auth, db, routes
from .validation import MAX_PASSWORD_LENGTH

ROOT = Path(__file__).resolve().parent.parent


def create_app(test_config=None):
    if test_config is None:
        load_dotenv(ROOT / ".env", override=False)

    app = Flask(__name__, static_folder=None)
    app.config.from_mapping(
        DATABASE=ROOT / "instance" / "api.sqlite3",
        JWT_SECRET=os.environ.get("JWT_SECRET", ""),
        BOOTSTRAP_USERNAME=os.environ.get("BOOTSTRAP_USERNAME", "labuser"),
        BOOTSTRAP_PASSWORD=os.environ.get("BOOTSTRAP_PASSWORD", ""),
        JWT_ISSUER="infosec-lab1",
        JWT_AUDIENCE="infosec-api",
        JWT_TTL_SECONDS=900,
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config is not None:
        app.config.update(test_config)

    _validate_config(app.config)
    app.config["DUMMY_PASSWORD_HASH"] = generate_password_hash(
        secrets.token_urlsafe(32), method="scrypt:32768:8:1"
    )

    db.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(routes.bp)
    app.before_request(auth.authenticate_request)

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store"
        if response.status_code == 401:
            response.headers["WWW-Authenticate"] = "Bearer"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        messages = {
            400: "Invalid request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not found",
            405: "Method not allowed",
            413: "Request too large",
            415: "Content-Type must be application/json",
        }
        return jsonify(error=messages.get(error.code, "Request failed")), error.code

    @app.errorhandler(Exception)
    def unexpected_error(error):
        app.logger.exception("Unhandled application error")
        return jsonify(error="Internal server error"), 500

    with app.app_context():
        db.initialize_database()

    return app


def _validate_config(config):
    secret = config["JWT_SECRET"]
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise ValueError("JWT_SECRET must contain at least 32 bytes; run python scripts/init_env.py")
    username = config["BOOTSTRAP_USERNAME"]
    if not isinstance(username, str) or re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username) is None:
        raise ValueError("BOOTSTRAP_USERNAME must contain 3-64 letters, digits, dots, dashes or underscores")
    password = config["BOOTSTRAP_PASSWORD"]
    if not isinstance(password, str) or password.isspace() or not 12 <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError("BOOTSTRAP_PASSWORD must contain 12-256 characters")
