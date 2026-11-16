"""Normalize untrusted PostgreSQL text without changing literal JSON escapes."""

import json


def text(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return value
    # Python can contain lone UTF-16 surrogates even though UTF-8 cannot.
    return "".join("\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c for c in value if c != "\x00")


def value(data):
    if isinstance(data, dict):
        return {text(k): value(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [value(v) for v in data]
    return text(data)


def json_text(data):
    """Accept an already serialized JSON document or a Python JSON value."""
    if isinstance(data, str):
        data = json.loads(data)
    return json.dumps(value(data), ensure_ascii=False, default=str)
