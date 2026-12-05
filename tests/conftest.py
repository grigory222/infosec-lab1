import secrets

import pytest

from secure_api import create_app


@pytest.fixture()
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "DATABASE": tmp_path / "test.sqlite3",
        "JWT_SECRET": secrets.token_hex(32),
        "BOOTSTRAP_USERNAME": "labuser",
        "BOOTSTRAP_PASSWORD": "test-password-123",
    })


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_headers(client):
    response = client.post("/auth/login", json={
        "username": "labuser", "password": "test-password-123",
    })
    return {"Authorization": "Bearer " + response.json["accessToken"]}
