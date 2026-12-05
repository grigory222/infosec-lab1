"""Protected endpoints and escaping at the JSON response boundary."""

from html import escape

from flask import Blueprint, g, jsonify

from .db import create_note, list_notes
from .validation import read_fields

bp = Blueprint("notes", __name__)


def note_response(note):
    return {
        "id": note["id"],
        "title": escape(note["title"], quote=True),
        "content": escape(note["content"], quote=True),
    }


@bp.get("/api/data")
def data():
    return jsonify([note_response(note) for note in list_notes(g.user["id"])])


@bp.post("/api/notes")
def create():
    fields = read_fields({"title": 160, "content": 4000})
    note = create_note(g.user["id"], fields["title"], fields["content"])
    return jsonify(note_response(note)), 201
