"""SQLite connections, schema initialization and parameterized queries."""

import sqlite3
from pathlib import Path

from flask import current_app, g
from werkzeug.security import generate_password_hash


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(exception=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_app(app):
    app.teardown_appcontext(close_db)


def initialize_database():
    Path(current_app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    connection = get_db()
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    connection.executescript(schema)
    username = current_app.config["BOOTSTRAP_USERNAME"]
    if find_user_by_username(username) is None:
        password_hash = generate_password_hash(
            current_app.config["BOOTSTRAP_PASSWORD"], method="scrypt:32768:8:1"
        )
        with connection:
            connection.execute(
                "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )


def find_user_by_username(username):
    return get_db().execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()


def find_user_by_id(user_id):
    return get_db().execute(
        "SELECT id, username FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def list_notes(owner_id):
    return get_db().execute(
        "SELECT id, title, content FROM notes WHERE owner_id = ? ORDER BY id", (owner_id,)
    ).fetchall()


def create_note(owner_id, title, content):
    connection = get_db()
    with connection:
        cursor = connection.execute(
            "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)",
            (owner_id, title, content),
        )
    return {"id": cursor.lastrowid, "title": title, "content": content}
