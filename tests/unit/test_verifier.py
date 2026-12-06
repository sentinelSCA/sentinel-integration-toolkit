import base64
import unittest

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.profiles.virtuals_v1 import (
    REQUIRED_SIGNED,
    SCHEMA_VERSION,
)
from sentinel_toolkit.verification.codec import (
    canonical_json,
    sha256_hex,
)
from sentinel_toolkit.verification.verifier import (
    TrustConfig,
    RequestContext,
    verify_response,
)


class VerifierTests(unittest.TestCase):

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()

        self.trust = TrustConfig(
            "synthetic-worker",
            base64.b64encode(
                self.key.public_key().public_bytes_raw()
            ).decode("ascii"),
        )

        self.action = {
            "type": "read_url",
            "target": "https://example.invalid/health",
        }

        self.context = RequestContext.from_action(
            request_id="synthetic-request",
            agent_id="synthetic-agent",
            capability="synthetic-read",
            action=self.action,
        )

        now = datetime.now(timezone.utc)

        self.payload = {
            "schema_version": SCHEMA_VERSION,
            "worker_id": "synthetic-worker",
            "request_id": "synthetic-request",
            "requesting_agent": "synthetic-agent",
            "agent_id": "synthetic-agent",
            "mode": "enforce",
            "proposed_action": self.action,
            "capability_required": "synthetic-read",
            "capability_granted": True,
            "decision": "allow",
            "issued_at": now.isoformat(),
            "expires_at": (
                now + timedelta(seconds=120)
            ).isoformat(),
            "execution_permit": "sentinel_permit_synthetic",
        }

    def signed(self, payload=None):
        payload = dict(
            self.payload if payload is None else payload
        )

        encoded = canonical_json(payload)

        return {
            **payload,
            "signed_fields": sorted(payload),
            "signature_alg": "Ed25519",
            "signature_payload_sha256": sha256_hex(encoded),
            "signature": base64.b64encode(
                self.key.sign(encoded)
            ).decode("ascii"),
        }

    def changed(self, **changes):
        return self.signed({
            **self.payload,
            **changes,
        })

    def verify(self, response, trust=None):
        return verify_response(
            canonical_json(response),
            context=self.context,
            trust=self.trust if trust is None else trust,
        )

    def reject(self, response, trust=None):
        with self.assertRaises(AuthorizationBlocked):
            self.verify(response, trust)

    def test_valid_allow(self):
        result = self.verify(self.signed())
        self.assertEqual(
            result.permit_id,
            "sentinel_permit_synthetic",
        )

    def test_missing_signed_field(self):
        payload = dict(self.payload)
        del payload["execution_permit"]
        self.reject(self.signed(payload))

    def test_duplicate_signed_field(self):
        response = self.signed()
        response["signed_fields"].append("decision")
        self.reject(response)

    def test_malformed_signed_field(self):
        response = self.signed()
        response["signed_fields"].append({})
        self.reject(response)

    def test_wrong_algorithm(self):
        response = self.signed()
        response["signature_alg"] = "unknown"
        self.reject(response)

    def test_wrong_digest(self):
        response = self.signed()
        response["signature_payload_sha256"] = "0" * 64
        self.reject(response)

    def test_modified_signed_payload(self):
        response = self.signed()
        response["agent_id"] = "modified"
        self.reject(response)

    def test_modified_payload_and_digest(self):
        response = self.signed()
        response["agent_id"] = "modified"

        payload = {
            field: response[field]
            for field in response["signed_fields"]
        }

        response["signature_payload_sha256"] = (
            sha256_hex(canonical_json(payload))
        )

        self.reject(response)

    def test_invalid_signature(self):
        response = self.signed()
        response["signature"] = base64.b64encode(
            bytes(64)
        ).decode("ascii")
        self.reject(response)

    def test_untrusted_key(self):
        other = Ed25519PrivateKey.generate()

        trust = TrustConfig(
            "synthetic-worker",
            base64.b64encode(
                other.public_key().public_bytes_raw()
            ).decode("ascii"),
        )

        self.reject(self.signed(), trust)

    def test_expired(self):
        now = datetime.now(timezone.utc)

        self.reject(self.changed(
            issued_at=(
                now - timedelta(seconds=120)
            ).isoformat(),
            expires_at=(
                now - timedelta(seconds=1)
            ).isoformat(),
        ))

    def test_future_issuance(self):
        now = datetime.now(timezone.utc)

        self.reject(self.changed(
            issued_at=(
                now + timedelta(seconds=60)
            ).isoformat(),
            expires_at=(
                now + timedelta(seconds=120)
            ).isoformat(),
        ))

    def test_excessive_ttl(self):
        now = datetime.now(timezone.utc)

        self.reject(self.changed(
            expires_at=(
                now + timedelta(seconds=600)
            ).isoformat(),
        ))

    def test_timestamp_without_offset(self):
        self.reject(self.changed(
            issued_at="2026-01-01T00:00:00"
        ))

    def test_invalid_interval(self):
        self.reject(self.changed(
            expires_at=self.payload["issued_at"]
        ))

    def test_unsigned_metadata_cannot_override_deny(self):
        response = self.changed(decision="deny")
        response["status"] = "ALLOW"
        response["authorized"] = True
        self.reject(response)

    def test_action_snapshot_immutable(self):
        response = self.signed()

        # Freeze the signed wire representation before
        # modifying the original mutable action.
        signed_wire = canonical_json(response)
        original_action = self.context.action_bytes

        self.action["target"] = "modified"

        self.assertEqual(
            self.context.action_bytes,
            original_action,
        )

        self.assertNotEqual(
            canonical_json(self.action),
            original_action,
        )

        # The original signed bytes remain authentic.
        result = verify_response(
            signed_wire,
            context=self.context,
            trust=self.trust,
        )

        self.assertEqual(
            result.action_sha256,
            sha256_hex(original_action),
        )

        # The mutated response must still fail closed.
        with self.assertRaises(AuthorizationBlocked):
            self.verify(response)

    def test_verified_result_immutable(self):
        result = self.verify(self.signed())

        with self.assertRaises(FrozenInstanceError):
            result.permit_id = "modified"

    def test_required_field_coverage(self):
        self.assertEqual(
            set(self.payload),
            set(REQUIRED_SIGNED),
        )


def rejection_test(changes):
    def test(self):
        self.reject(self.changed(**changes))
    return test


CASES = {
    "signed_deny": {"decision": "deny"},
    "wrong_worker": {"worker_id": "other"},
    "wrong_agent": {"agent_id": "other"},
    "wrong_requesting_agent": {"requesting_agent": "other"},
    "wrong_request": {"request_id": "other"},
    "wrong_capability": {"capability_required": "write"},
    "wrong_action": {"proposed_action": {"type": "write"}},
    "wrong_mode": {"mode": "observe"},
    "wrong_schema": {"schema_version": "unknown"},
    "grant_false": {"capability_granted": False},
    "grant_integer": {"capability_granted": 1},
    "missing_permit": {"execution_permit": None},
    "empty_permit_suffix": {"execution_permit": "sentinel_permit_"},
}

for name, changes in CASES.items():
    setattr(
        VerifierTests,
        "test_" + name,
        rejection_test(changes),
    )


if __name__ == "__main__":
    unittest.main()
