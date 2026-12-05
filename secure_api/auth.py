"""Login, token issuance and authentication before protected requests."""

import re
from datetime import datetime, timedelta, timezone

import jwt
from flask import Blueprint, abort, current_app, g, jsonify, request
from werkzeug.security import check_password_hash

from .db import find_user_by_id, find_user_by_username
from .validation import MAX_PASSWORD_LENGTH, read_fields

bp = Blueprint("auth", __name__)


def issue_token(user_id):
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "iss": current_app.config["JWT_ISSUER"],
            "aud": current_app.config["JWT_AUDIENCE"],
            "iat": now,
            "exp": now + timedelta(seconds=current_app.config["JWT_TTL_SECONDS"]),
        },
        current_app.config["JWT_SECRET"],
        algorithm="HS256",
    )


def authenticate_request():
    if request.path == "/auth/login" and request.method == "POST":
        return None

    authorization = request.headers.get("Authorization", "").split()
    if len(authorization) != 2 or authorization[0].lower() != "bearer":
        abort(401)
    try:
        claims = jwt.decode(
            authorization[1],
            current_app.config["JWT_SECRET"],
            algorithms=["HS256"],
            issuer=current_app.config["JWT_ISSUER"],
            audience=current_app.config["JWT_AUDIENCE"],
            options={"require": ["sub", "iss", "aud", "iat", "exp"]},
        )
    except jwt.InvalidTokenError:
        abort(401)

    subject = claims["sub"]
    if not isinstance(subject, str) or re.fullmatch(r"[1-9][0-9]*", subject) is None:
        abort(401)
    # Binding as text avoids integer-overflow errors for untrusted subject values.
    g.user = find_user_by_id(subject)
    if g.user is None:
        abort(401)
    return None


@bp.post("/auth/login")
def login():
    fields = read_fields({"username": 64, "password": MAX_PASSWORD_LENGTH})
    user = find_user_by_username(fields["username"])
    stored_hash = user["password_hash"] if user is not None else current_app.config["DUMMY_PASSWORD_HASH"]
    matches = check_password_hash(stored_hash, fields["password"])
    if user is None or not matches:
        return jsonify(error="Invalid credentials"), 401
    return jsonify(
        accessToken=issue_token(user["id"]),
        tokenType="Bearer",
        expiresIn=current_app.config["JWT_TTL_SECONDS"],
    )
