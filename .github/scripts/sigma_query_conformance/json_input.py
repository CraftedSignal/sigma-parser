"""Lossless, duplicate-safe JSON input for conformance evidence."""

from dataclasses import dataclass
import json


@dataclass(frozen=True)
class Number:
    """The exact JSON number token, distinct from strings and booleans."""

    lexeme: str


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _nonfinite(token):
    raise ValueError(f"nonfinite JSON value: {token}")


def loads(data):
    """Decode one JSON value, retaining numeric tokens and rejecting duplicates."""
    return json.loads(data, object_pairs_hook=_object, parse_int=Number,
                      parse_float=Number, parse_constant=_nonfinite)
