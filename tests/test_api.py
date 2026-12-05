import json
from datetime import datetime, timedelta, timezone
from html import escape

import jwt
import pytest
from werkzeug.security import check_password_hash, generate_password_hash

from secure_api import create_app
from secure_api.db import get_db


def claims_for(app):
    now = datetime.now(timezone.utc)
    return {
        "sub": "1",
        "iss": app.config["JWT_ISSUER"],
        "aud": app.config["JWT_AUDIENCE"],
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }


def token_header(app, claims, algorithm="HS256", key=None):
    token = jwt.encode(claims, key or app.config["JWT_SECRET"], algorithm=algorithm)
    return {"Authorization": "Bearer " + token}


def test_login_returns_real_signed_token(app, client):
    response = client.post("/auth/login", json={"username": "labuser", "password": "test-password-123"})
    assert response.status_code == 200
    assert response.json["tokenType"] == "Bearer"
    assert response.json["expiresIn"] == 900
    assert "Set-Cookie" not in response.headers
    decoded = jwt.decode(
        response.json["accessToken"], app.config["JWT_SECRET"], algorithms=["HS256"],
        issuer=app.config["JWT_ISSUER"], audience=app.config["JWT_AUDIENCE"],
    )
    assert decoded["sub"] == "1"
    assert decoded["exp"] - decoded["iat"] == 900
    assert "password" not in decoded
    response = client.get("/api/data", headers={"Authorization": "Bearer " + response.json["accessToken"]})
    assert response.status_code == 200
    assert response.json == []


@pytest.mark.parametrize("username,password", [
    ("labuser", "wrong-password"),
    ("nonexistent", "test-password-123"),
    ("' OR '1'='1' --", "test-password-123"),
])
def test_invalid_credentials_do_not_authenticate(client, username, password):
    response = client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 401
    assert response.json == {"error": "Invalid credentials"}


@pytest.mark.parametrize("method,url", [("get", "/api/data"), ("post", "/api/notes")])
@pytest.mark.parametrize("authorization", [None, "Bearer invalid", "Basic abc", "Bearer", "Bearer a b"])
def test_protected_endpoints_require_bearer(client, method, url, authorization):
    headers = {} if authorization is None else {"Authorization": authorization}
    response = getattr(client, method)(url, headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_password_is_hashed_and_salted(app):
    with app.app_context():
        stored = get_db().execute("SELECT password_hash FROM users WHERE username = ?", ("labuser",)).fetchone()[0]
    assert stored.startswith("scrypt:32768:8:1$")
    assert stored != "test-password-123"
    assert check_password_hash(stored, "test-password-123")
    assert generate_password_hash("test-password-123", method="scrypt:32768:8:1") != stored


def test_notes_escape_html_and_treat_sql_as_text(app, client, auth_headers):
    payload = "<script>alert('xss')</script>'; DROP TABLE users; --"
    response = client.post("/api/notes", headers=auth_headers, json={"title": "<b>Title</b>", "content": payload})
    assert response.status_code == 201
    assert response.json["title"] == "&lt;b&gt;Title&lt;/b&gt;"
    assert response.json["content"] == escape(payload, quote=True)
    assert isinstance(response.json["id"], int)
    listed = client.get("/api/data", headers=auth_headers)
    assert listed.status_code == 200
    assert listed.json == [response.json]
    with app.app_context():
        assert get_db().execute("SELECT content FROM notes").fetchone()[0] == payload
        assert get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_users_cannot_choose_owner_or_read_each_others_notes(app, client, auth_headers):
    with app.app_context():
        connection = get_db()
        with connection:
            cursor = connection.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                                        ("another-user", generate_password_hash("another-password-123")))
            second_id = cursor.lastrowid
    assert client.post("/api/notes", headers=auth_headers, json={
        "title": "Private", "content": "Only mine", "owner_id": second_id,
    }).status_code == 400
    assert client.post("/api/notes", headers=auth_headers,
                       json={"title": "Private", "content": "Only mine"}).status_code == 201
    second_claims = claims_for(app)
    second_claims["sub"] = str(second_id)
    response = client.get("/api/data", headers=token_header(app, second_claims))
    assert response.status_code == 200
    assert response.json == []


@pytest.mark.parametrize("payload", [
    {}, [], None,
    {"title": " ", "content": "Text"},
    {"title": 42, "content": "Text"},
    {"title": "x" * 161, "content": "Text"},
    {"title": "Title", "content": "x" * 4001},
    {"title": "Title", "content": "Text", "extra": "unexpected"},
])
def test_invalid_note_input_is_rejected(client, auth_headers, payload):
    response = client.post("/api/notes", headers=auth_headers,
                           data=json.dumps(payload), content_type="application/json")
    assert response.status_code == 400
    assert response.json == {"error": "Invalid request"}


def test_content_type_json_and_request_size_are_checked(client, auth_headers):
    assert client.post("/auth/login", data="{}").status_code == 415
    assert client.post("/auth/login", data="{", content_type="application/json").status_code == 400
    assert client.post("/api/notes", headers=auth_headers, data="x" * 65537,
                       content_type="application/json").status_code == 413


@pytest.mark.parametrize("missing", ["sub", "iss", "aud", "iat", "exp"])
def test_missing_required_claims_are_rejected(app, client, missing):
    claims = claims_for(app)
    del claims[missing]
    assert client.get("/api/data", headers=token_header(app, claims)).status_code == 401


@pytest.mark.parametrize("field,value", [
    ("iss", "wrong-issuer"), ("aud", "wrong-audience"),
    ("sub", ""), ("sub", "' OR 1=1 --"), ("sub", "9999999999999999999999999999999999"),
    ("exp", 1), ("exp", "not-a-number"), ("exp", {}), ("iat", {}),
])
def test_invalid_claims_are_rejected(app, client, field, value):
    claims = claims_for(app)
    claims[field] = value
    assert client.get("/api/data", headers=token_header(app, claims)).status_code == 401


def test_future_token_is_rejected(app, client):
    claims = claims_for(app)
    claims["iat"] = datetime.now(timezone.utc) + timedelta(hours=1)
    claims["exp"] = datetime.now(timezone.utc) + timedelta(hours=2)
    assert client.get("/api/data", headers=token_header(app, claims)).status_code == 401


def test_wrong_signature_wrong_algorithm_and_unsigned_tokens_are_rejected(app, client):
    claims = claims_for(app)
    assert client.get("/api/data", headers=token_header(app, claims, key="another-random-key-at-least-32-bytes")).status_code == 401
    assert client.get("/api/data", headers=token_header(app, claims, algorithm="HS384")).status_code == 401
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    assert client.get("/api/data", headers={"Authorization": "Bearer " + unsigned}).status_code == 401


def test_deleted_user_token_is_rejected(app, client, auth_headers):
    with app.app_context():
        connection = get_db()
        with connection:
            connection.execute("DELETE FROM users")
    assert client.get("/api/data", headers=auth_headers).status_code == 401


def test_security_headers_and_no_html_errors(client):
    response = client.get("/api/data")
    assert response.is_json
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert "Set-Cookie" not in response.headers


def test_existing_account_password_is_not_changed_on_restart(app):
    replacement_config = {
        "TESTING": True, "DATABASE": app.config["DATABASE"], "JWT_SECRET": app.config["JWT_SECRET"],
        "BOOTSTRAP_USERNAME": "labuser", "BOOTSTRAP_PASSWORD": "a-different-password",
    }
    restarted = create_app(replacement_config).test_client()
    assert restarted.post("/auth/login", json={"username": "labuser", "password": "test-password-123"}).status_code == 200
    assert restarted.post("/auth/login", json={"username": "labuser", "password": "a-different-password"}).status_code == 401


@pytest.mark.parametrize("overrides", [
    {"JWT_SECRET": "short"}, {"BOOTSTRAP_PASSWORD": "short"}, {"BOOTSTRAP_USERNAME": "bad name"},
])
def test_unsafe_configuration_fails_before_creating_database(tmp_path, overrides):
    database = tmp_path / "should-not-exist.sqlite3"
    config = {"TESTING": True, "DATABASE": database, "JWT_SECRET": "a-random-test-key-at-least-32-bytes",
              "BOOTSTRAP_USERNAME": "labuser", "BOOTSTRAP_PASSWORD": "test-password-123"}
    config.update(overrides)
    with pytest.raises(ValueError):
        create_app(config)
    assert not database.exists()
