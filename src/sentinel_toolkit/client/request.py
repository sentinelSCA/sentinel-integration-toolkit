"""Authorization request construction."""

from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.verification.codec import (
    canonical_json,
    parse_response,
)
from sentinel_toolkit.verification.verifier import RequestContext

MAX_REQUEST_BYTES = 65536


def build_request(context, *, workforce_id):
    if type(context) is not RequestContext:
        raise AuthorizationBlocked("invalid request context")

    identifiers = (
        context.request_id,
        context.agent_id,
        context.capability,
        workforce_id,
    )

    if not all(
        type(value) is str and bool(value.strip())
        for value in identifiers
    ):
        raise AuthorizationBlocked("invalid request identifier")

    action = parse_response(context.action_bytes)

    if canonical_json(action) != context.action_bytes:
        raise AuthorizationBlocked("noncanonical action snapshot")

    payload = {
        "request_id": context.request_id,
        "requesting_agent": context.agent_id,
        "agent_id": context.agent_id,
        "workforce_id": workforce_id,
        "mode": "enforce",
        "capability": context.capability,
        "proposed_action": action,
    }

    encoded = canonical_json(payload)

    if len(encoded) > MAX_REQUEST_BYTES:
        raise AuthorizationBlocked("request exceeds size limit")

    return encoded
