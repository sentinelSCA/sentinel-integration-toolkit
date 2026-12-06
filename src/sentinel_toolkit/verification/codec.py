"""Strict JSON processing for signed authorization messages."""

import hashlib
import json
import math

from sentinel_toolkit.errors import AuthorizationBlocked

MAX_RESPONSE_BYTES = 65536


def _validate_json_value(value):
    if value is None or type(value) in (str, int, bool):
        return

    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        return

    if type(value) is list:
        for item in value:
            _validate_json_value(item)
        return

    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("JSON object key must be a string")
            _validate_json_value(item)
        return

    raise ValueError("unsupported JSON value")


def canonical_json(value):
    """Serialize using the existing Sentinel worker profile."""

    try:
        _validate_json_value(value)

        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

    except (
        ValueError,
        TypeError,
        UnicodeError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise AuthorizationBlocked(
            "canonical serialization rejected"
        ) from exc


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value

    return result


def _reject_constant(value):
    raise ValueError("non-finite JSON constant")


def parse_response(raw):
    """Parse an untrusted bounded JSON authorization response."""

    if type(raw) is not bytes:
        raise AuthorizationBlocked("response must be bytes")

    if not raw or len(raw) > MAX_RESPONSE_BYTES:
        raise AuthorizationBlocked("invalid response size")

    try:
        response = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )

        if not isinstance(response, dict):
            raise ValueError("expected JSON object")

        canonical_json(response)

        return response

    except (
        ValueError,
        TypeError,
        UnicodeError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise AuthorizationBlocked(
            "malformed authorization response"
        ) from exc
