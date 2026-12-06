import base64
import unittest

from datetime import datetime, timezone, timedelta
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import (
    ExecutorGuard,
    DispatchUncertain,
)

from sentinel_toolkit.profiles.virtuals_v1 import (
    SCHEMA_VERSION,
)

from sentinel_toolkit.verification.codec import (
    canonical_json,
    sha256_hex,
)

from sentinel_toolkit.verification.verifier import (
    RequestContext,
    TrustConfig,
    verify_response,
)


class SyntheticReplayStore:
    """Single-threaded test fixture, not a production store."""

    def __init__(self):
        self.requests = set()
        self.permits = set()
        self.claim_count = 0

    def claim(self, claim):
        self.claim_count += 1

        request = (
            claim.worker_id,
            claim.request_id,
        )

        permit = (
            claim.worker_id,
            claim.permit_id,
        )

        if (
            request in self.requests
            or permit in self.permits
        ):
            return False

        self.requests.add(request)
        self.permits.add(permit)

        return True


class GuardTests(unittest.TestCase):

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
            request_id="request-1",
            agent_id="agent-1",
            capability="synthetic-read",
            action=self.action,
        )

        self.now = datetime.now(timezone.utc)

        self.payload = {
            "schema_version": SCHEMA_VERSION,
            "worker_id": "synthetic-worker",
            "request_id": "request-1",
            "requesting_agent": "agent-1",
            "agent_id": "agent-1",
            "mode": "enforce",
            "proposed_action": self.action,
            "capability_required": "synthetic-read",
            "capability_granted": True,
            "decision": "allow",
            "issued_at": self.now.isoformat(),
            "expires_at": (
                self.now + timedelta(seconds=120)
            ).isoformat(),
            "execution_permit": "sentinel_permit_test1",
        }

        self.store = SyntheticReplayStore()

        self.dispatcher = Mock(
            return_value={"executed": True}
        )

        self.guard = ExecutorGuard(
            trust=self.trust,
            replay_store=self.store,
            dispatcher=self.dispatcher,
        )

    def signed(self, **changes):
        payload = {
            **self.payload,
            **changes,
        }

        encoded = canonical_json(payload)

        return canonical_json({
            **payload,
            "signed_fields": sorted(payload),
            "signature_alg": "Ed25519",
            "signature_payload_sha256": sha256_hex(encoded),
            "signature": base64.b64encode(
                self.key.sign(encoded)
            ).decode("ascii"),
        })

    def execute(self, raw=None, context=None):
        return self.guard.execute(
            self.signed() if raw is None else raw,
            context=self.context if context is None else context,
        )

    def test_valid_allow_dispatches_once(self):
        self.assertEqual(
            self.execute(),
            {"executed": True},
        )

        self.dispatcher.assert_called_once()
        self.assertEqual(self.store.claim_count, 1)

    def test_signed_deny_never_dispatches(self):
        with self.assertRaises(AuthorizationBlocked):
            self.execute(self.signed(decision="deny"))

        self.dispatcher.assert_not_called()
        self.assertEqual(self.store.claim_count, 0)

    def test_unsigned_allow_never_dispatches(self):
        with self.assertRaises(AuthorizationBlocked):
            self.execute(b'{"decision":"allow"}')

        self.dispatcher.assert_not_called()

    def test_invalid_signature_never_dispatches(self):
        from sentinel_toolkit.verification.codec import (
            parse_response,
        )

        response = parse_response(self.signed())

        response["signature"] = base64.b64encode(
            bytes(64)
        ).decode("ascii")

        with self.assertRaises(AuthorizationBlocked):
            self.execute(canonical_json(response))

        self.dispatcher.assert_not_called()

    def test_verified_object_not_accepted(self):
        verified = verify_response(
            self.signed(),
            context=self.context,
            trust=self.trust,
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(verified)

        self.dispatcher.assert_not_called()

    def test_action_binding(self):
        raw = self.signed(
            proposed_action={"type": "write"}
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.dispatcher.assert_not_called()

    def test_immutable_dispatch_snapshot(self):
        raw = self.signed()
        original = self.context.action_bytes

        self.action["target"] = "modified"

        self.execute(raw)

        dispatched_bytes, verified = (
            self.dispatcher.call_args.args
        )

        self.assertEqual(dispatched_bytes, original)

        self.assertEqual(
            verified.action_sha256,
            sha256_hex(original),
        )

    def test_request_binding(self):
        with self.assertRaises(AuthorizationBlocked):
            self.execute(
                self.signed(request_id="different")
            )

        self.dispatcher.assert_not_called()

    def test_exact_replay_blocked(self):
        raw = self.signed()

        self.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.dispatcher.assert_called_once()

    def test_same_request_new_permit_blocked(self):
        self.execute()

        with self.assertRaises(AuthorizationBlocked):
            self.execute(
                self.signed(
                    execution_permit="sentinel_permit_test2"
                )
            )

        self.dispatcher.assert_called_once()

    def test_same_permit_new_request_blocked(self):
        self.execute()

        context = RequestContext.from_action(
            request_id="request-2",
            agent_id="agent-1",
            capability="synthetic-read",
            action=self.action,
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(
                self.signed(request_id="request-2"),
                context=context,
            )

        self.dispatcher.assert_called_once()

    def test_replay_store_failure_blocks_execution(self):
        self.store.claim = Mock(
            side_effect=OSError("private diagnostic")
        )

        with self.assertRaises(AuthorizationBlocked) as error:
            self.execute()

        self.assertNotIn(
            "private diagnostic",
            str(error.exception),
        )

        self.dispatcher.assert_not_called()

    def test_replay_store_non_boolean_rejected(self):
        self.store.claim = Mock(return_value=1)

        with self.assertRaises(AuthorizationBlocked):
            self.execute()

        self.dispatcher.assert_not_called()

    def test_missing_replay_store_rejected(self):
        with self.assertRaises(AuthorizationBlocked):
            ExecutorGuard(
                trust=self.trust,
                replay_store=None,
                dispatcher=self.dispatcher,
            )

    def test_invalid_dispatcher_rejected(self):
        with self.assertRaises(AuthorizationBlocked):
            ExecutorGuard(
                trust=self.trust,
                replay_store=self.store,
                dispatcher=None,
            )

    def test_expired_authorization_blocked(self):
        raw = self.signed(
            issued_at=(
                self.now - timedelta(seconds=120)
            ).isoformat(),
            expires_at=(
                self.now - timedelta(seconds=1)
            ).isoformat(),
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.dispatcher.assert_not_called()

    def test_expiry_after_replay_claim(self):
        raw = self.signed()

        with patch(
            "sentinel_toolkit.verification.verifier.datetime",
            wraps=datetime,
        ) as clock:

            clock.now.side_effect = [
                self.now,
                self.now + timedelta(seconds=121),
            ]

            with self.assertRaises(AuthorizationBlocked):
                self.execute(raw)

        self.assertEqual(self.store.claim_count, 1)
        self.assertEqual(len(self.store.permits), 1)
        self.dispatcher.assert_not_called()

    def test_dispatch_failure_not_retried(self):
        self.dispatcher.side_effect = OSError(
            "uncertain runtime failure"
        )

        raw = self.signed()

        with self.assertRaises(DispatchUncertain):
            self.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.dispatcher.assert_called_once()

    def test_async_dispatcher_rejected(self):
        async def dispatcher(action, decision):
            return None

        with self.assertRaises(AuthorizationBlocked):
            ExecutorGuard(
                trust=self.trust,
                replay_store=self.store,
                dispatcher=dispatcher,
            )

    def test_missing_response_bytes(self):
        with self.assertRaises(AuthorizationBlocked):
            self.guard.execute(
                None,
                context=self.context,
            )

        self.dispatcher.assert_not_called()


if __name__ == "__main__":
    unittest.main()
