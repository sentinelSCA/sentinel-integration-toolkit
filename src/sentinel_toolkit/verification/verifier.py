"""Independent verification of Sentinel worker decisions."""

import base64
import binascii
import hmac

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.profiles.virtuals_v1 import (
    SCHEMA_VERSION,
    SIGNATURE_ALGORITHM,
    REQUIRED_SIGNED,
    MAX_TTL_SECONDS,
    FUTURE_ISSUANCE_TOLERANCE_SECONDS,
)
from sentinel_toolkit.verification.codec import (
    canonical_json,
    parse_response,
    sha256_hex,
)


def require(condition, reason):
    if not condition:
        raise AuthorizationBlocked(reason)


def valid_identifier(value):
    return type(value) is str and bool(value.strip())


@dataclass(frozen=True, slots=True)
class TrustConfig:
    worker_id: str
    public_key_b64: str


@dataclass(frozen=True, slots=True)
class RequestContext:
    request_id: str
    agent_id: str
    capability: str
    action_bytes: bytes

    @classmethod
    def from_action(
        cls, *, request_id, agent_id, capability, action
    ):
        require(
            all(valid_identifier(v) for v in (
                request_id, agent_id, capability
            )),
            "invalid request context",
        )

        require(
            type(action) is dict,
            "action must be a JSON object",
        )

        return cls(
            request_id,
            agent_id,
            capability,
            canonical_json(action),
        )


@dataclass(frozen=True, slots=True)
class VerifiedDecision:
    """Verified result, not a standalone execution credential."""

    schema_version: str
    worker_id: str
    agent_id: str
    request_id: str
    capability: str
    permit_id: str
    action_sha256: str
    signed_payload_sha256: str
    signer_key_sha256: str
    issued_at: datetime
    expires_at: datetime


def parse_time(value):
    require(
        type(value) is str and bool(value),
        "invalid authorization timestamp",
    )

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.utcoffset() is None:
            raise ValueError("missing UTC offset")

        return parsed.astimezone(timezone.utc)

    except (ValueError, OverflowError) as exc:
        raise AuthorizationBlocked(
            "invalid authorization timestamp"
        ) from exc


def decode_b64(value, expected_length):
    require(
        type(value) is str,
        "invalid base64 value",
    )

    try:
        decoded = base64.b64decode(
            value,
            validate=True,
        )
    except (ValueError, binascii.Error) as exc:
        raise AuthorizationBlocked(
            "invalid base64 encoding"
        ) from exc

    require(
        len(decoded) == expected_length,
        "invalid cryptographic value length",
    )

    return decoded


def verify_response(
    raw_response: bytes,
    *,
    context: RequestContext,
    trust: TrustConfig,
) -> VerifiedDecision:

    require(
        type(trust) is TrustConfig
        and valid_identifier(trust.worker_id),
        "invalid trust configuration",
    )

    require(
        type(context) is RequestContext,
        "invalid request context",
    )

    require(
        all(valid_identifier(v) for v in (
            context.request_id,
            context.agent_id,
            context.capability,
        )),
        "invalid request identity",
    )

    require(
        type(context.action_bytes) is bytes,
        "invalid action snapshot",
    )

    require(
        canonical_json(
            parse_response(context.action_bytes)
        ) == context.action_bytes,
        "noncanonical action snapshot",
    )

    response = parse_response(raw_response)

    fields = response.get("signed_fields")

    require(
        type(fields) is list,
        "invalid signed fields",
    )

    require(
        all(type(field) is str for field in fields),
        "invalid signed field type",
    )

    require(
        len(fields) == len(set(fields)),
        "duplicate signed fields",
    )

    require(
        REQUIRED_SIGNED.issubset(fields),
        "incomplete signed enforcement contract",
    )

    require(
        all(field in response for field in fields),
        "missing signed field value",
    )

    require(
        response.get("signature_alg")
        == SIGNATURE_ALGORITHM,
        "unsupported signature algorithm",
    )

    payload = {
        field: response[field]
        for field in fields
    }

    signed_bytes = canonical_json(payload)
    digest = sha256_hex(signed_bytes)

    supplied_digest = response.get(
        "signature_payload_sha256"
    )

    require(
        type(supplied_digest) is str
        and supplied_digest.isascii()
        and hmac.compare_digest(supplied_digest, digest),
        "signed payload digest mismatch",
    )

    key_bytes = decode_b64(
        trust.public_key_b64, 32
    )

    signature = decode_b64(
        response.get("signature"), 64
    )

    try:
        key = Ed25519PublicKey.from_public_bytes(
            key_bytes
        )
        key.verify(signature, signed_bytes)

    except (InvalidSignature, ValueError) as exc:
        raise AuthorizationBlocked(
            "Ed25519 signature rejected"
        ) from exc

    checks = {
        "schema mismatch":
            payload["schema_version"] == SCHEMA_VERSION,

        "worker mismatch":
            payload["worker_id"] == trust.worker_id,

        "agent mismatch":
            payload["agent_id"] == context.agent_id,

        "requesting agent mismatch":
            payload["requesting_agent"] == context.agent_id,

        "request mismatch":
            payload["request_id"] == context.request_id,

        "capability mismatch":
            payload["capability_required"] == context.capability,

        "action mismatch":
            type(payload["proposed_action"]) is dict
            and canonical_json(payload["proposed_action"])
            == context.action_bytes,

        "non-enforcing authorization":
            payload["mode"] == "enforce",

        "capability not granted":
            payload["capability_granted"] is True,

        "policy did not authorize execution":
            payload["decision"] == "allow",
    }

    for reason, passed in checks.items():
        require(passed, reason)

    permit = payload["execution_permit"]

    require(
        type(permit) is str
        and permit.startswith("sentinel_permit_")
        and len(permit) > len("sentinel_permit_")
        and not any(c.isspace() for c in permit),
        "invalid permit identifier",
    )

    issued = parse_time(payload["issued_at"])
    expires = parse_time(payload["expires_at"])
    now = datetime.now(timezone.utc)

    try:
        require(
            issued <= now + timedelta(
                seconds=FUTURE_ISSUANCE_TOLERANCE_SECONDS
            ),
            "authorization issued in the future",
        )

        require(expires > now, "authorization expired")

        require(
            expires > issued,
            "invalid authorization interval",
        )

        require(
            expires - issued <= timedelta(
                seconds=MAX_TTL_SECONDS
            ),
            "authorization TTL exceeds profile limit",
        )

    except OverflowError as exc:
        raise AuthorizationBlocked(
            "invalid authorization interval"
        ) from exc

    return VerifiedDecision(
        schema_version=SCHEMA_VERSION,
        worker_id=trust.worker_id,
        agent_id=context.agent_id,
        request_id=context.request_id,
        capability=context.capability,
        permit_id=permit,
        action_sha256=sha256_hex(context.action_bytes),
        signed_payload_sha256=digest,
        signer_key_sha256=sha256_hex(key_bytes),
        issued_at=issued,
        expires_at=expires,
    )
