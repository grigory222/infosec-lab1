"""Strict JSON-object validation shared by the two POST endpoints."""

from flask import abort, request

MAX_PASSWORD_LENGTH = 256


def read_fields(limits):
    payload = request.get_json()
    if not isinstance(payload, dict) or set(payload) != set(limits):
        abort(400)
    for name, maximum_length in limits.items():
        value = payload[name]
        if not isinstance(value, str) or not value.strip() or len(value) > maximum_length:
            abort(400)
    return payload
