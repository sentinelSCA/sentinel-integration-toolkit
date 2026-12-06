"""Compatibility constants for Sentinel Virtuals Worker V1."""

SCHEMA_VERSION = "sentinel_virtuals_governance_worker_v1"

ENDPOINT = "/api/v2/integrations/virtuals/worker/govern"

SIGNATURE_ALGORITHM = "Ed25519"

MAX_TTL_SECONDS = 330

FUTURE_ISSUANCE_TOLERANCE_SECONDS = 30

REQUIRED_SIGNED = frozenset({
    "schema_version",
    "worker_id",
    "request_id",
    "requesting_agent",
    "agent_id",
    "mode",
    "proposed_action",
    "capability_required",
    "capability_granted",
    "decision",
    "issued_at",
    "expires_at",
    "execution_permit",
})
