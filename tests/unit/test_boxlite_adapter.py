import asyncio
import base64
import json
import tempfile
import unittest

from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import (
    DispatchUncertain,
)

from sentinel_toolkit.enforcement.sqlite_store import (
    SQLiteReplayStore,
)

from sentinel_toolkit.profiles.virtuals_v1 import (
    SCHEMA_VERSION,
)

from sentinel_toolkit.verification.codec import (
    canonical_json,
    parse_response,
    sha256_hex,
)

from sentinel_toolkit.verification.verifier import (
    RequestContext,
    TrustConfig,
)

from sentinel_toolkit.adapters.boxlite.health import (
    BoxLiteHealthAdapter,
    HEALTH_URL,
    CAPABILITY,
    GUEST_CODE,
)


class FakeBox:

    def __init__(self):
        self.exec = AsyncMock(
            return_value=SimpleNamespace(
                exit_code=0,
                stdout=json.dumps({
                    "url": HEALTH_URL,
                    "status": 200,
                }),
            )
        )

    async def __aenter__(self):
        return self

    async def __aexit__(
        self, exc_type, exc_value, traceback
    ):
        return False


class BoxLiteAdapterTests(unittest.TestCase):

    def setUp(self):

        self.key = Ed25519PrivateKey.generate()

        self.trust = TrustConfig(
            "synthetic-worker",
            base64.b64encode(
                self.key.public_key().public_bytes_raw()
            ).decode("ascii"),
        )

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.path = (
            Path(self.directory.name) / "replay.sqlite3"
        )

        self.store = SQLiteReplayStore.initialize(
            self.path
        )

        # Syntactically valid synthetic digest.
        # No actual image is fetched by these tests.
        self.image = "python@sha256:" + "a" * 64

        self.box = FakeBox()
        self.factory = Mock(return_value=self.box)

        runtime_patch = patch(
            "sentinel_toolkit.adapters.boxlite.health._new_box",
            self.factory,
        )

        runtime_patch.start()
        self.addCleanup(runtime_patch.stop)

        self.adapter = self.new_adapter(self.store)

        self.action = {
            "type": "read_url",
            "target": HEALTH_URL,
        }

        self.context = self.make_context()

        self.now = datetime.now(timezone.utc)

        self.payload = {
            "schema_version": SCHEMA_VERSION,
            "worker_id": "synthetic-worker",
            "request_id": "request-1",
            "requesting_agent": "agent-1",
            "agent_id": "agent-1",
            "mode": "enforce",
            "proposed_action": self.action,
            "capability_required": CAPABILITY,
            "capability_granted": True,
            "decision": "allow",
            "issued_at": self.now.isoformat(),
            "expires_at": (
                self.now + timedelta(seconds=120)
            ).isoformat(),
            "execution_permit":
                "sentinel_permit_synthetic1",
        }

    def new_adapter(self, store):
        return BoxLiteHealthAdapter(
            trust=self.trust,
            replay_store=store,
            image=self.image,
        )

    def make_context(
        self, action=None, capability=CAPABILITY
    ):
        return RequestContext.from_action(
            request_id="request-1",
            agent_id="agent-1",
            capability=capability,
            action=(
                self.action if action is None else action
            ),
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
            "signature_payload_sha256":
                sha256_hex(encoded),
            "signature": base64.b64encode(
                self.key.sign(encoded)
            ).decode("ascii"),
        })

    def execute(self, raw=None, context=None):

        return self.adapter.execute(
            self.signed() if raw is None else raw,
            context=(
                self.context if context is None else context
            ),
        )

    def assert_no_runtime(self):
        self.factory.assert_not_called()
        self.box.exec.assert_not_awaited()

    def test_valid_allow(self):

        result = self.execute()

        self.assertEqual(result, {
            "exit_code": 0,
            "url": HEALTH_URL,
            "status": 200,
        })

        self.factory.assert_called_once_with(self.image)

        self.box.exec.assert_awaited_once_with(
            "python",
            "-c",
            GUEST_CODE,
            self.payload["expires_at"],
            timeout=15,
        )

    def test_signed_deny(self):

        with self.assertRaises(AuthorizationBlocked):
            self.execute(self.signed(decision="deny"))

        self.assert_no_runtime()

    def test_unsigned_allow(self):

        with self.assertRaises(AuthorizationBlocked):
            self.execute(b'{"decision":"allow"}')

        self.assert_no_runtime()

    def test_unsupported_context_action(self):

        context = self.make_context(
            action={
                "type": "write_file",
                "target": "/tmp/example",
            },
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(context=context)

        self.assert_no_runtime()

    def test_unsupported_capability(self):

        context = self.make_context(
            capability="arbitrary-execution"
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(context=context)

        self.assert_no_runtime()

    def test_replay_blocked(self):

        raw = self.signed()

        self.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.factory.assert_called_once()
        self.box.exec.assert_awaited_once()

    def test_reopened_store_blocks_replay(self):

        raw = self.signed()

        self.execute(raw)

        self.adapter = self.new_adapter(
            SQLiteReplayStore(self.path)
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.factory.assert_called_once()
        self.box.exec.assert_awaited_once()

    def test_unpinned_image_rejected(self):

        for image in (
            "python:slim",
            "python:latest",
            "python@sha256:abc",
            None,
        ):
            with self.subTest(image=image):
                with self.assertRaises(AuthorizationBlocked):
                    BoxLiteHealthAdapter(
                        trust=self.trust,
                        replay_store=self.store,
                        image=image,
                    )

        self.assert_no_runtime()

    def test_expiry_during_runtime_initialization(self):

        raw = self.signed()

        with patch(
            "sentinel_toolkit.adapters.boxlite.health.datetime",
            wraps=datetime,
        ) as clock:

            clock.now.side_effect = [
                self.now,
                self.now + timedelta(seconds=121),
            ]

            with self.assertRaises(DispatchUncertain):
                self.execute(raw)

        self.factory.assert_called_once()
        self.box.exec.assert_not_awaited()

        # Authorization remains consumed.
        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

    def test_nonzero_guest_exit(self):

        self.box.exec.return_value.exit_code = 1

        with self.assertRaises(DispatchUncertain):
            self.execute()

        self.box.exec.assert_awaited_once()

    def test_malformed_guest_output(self):

        self.box.exec.return_value.stdout = "not-json"

        with self.assertRaises(DispatchUncertain):
            self.execute()

    def test_wrong_observed_url(self):

        self.box.exec.return_value.stdout = json.dumps({
            "url": "https://example.invalid",
            "status": 200,
        })

        with self.assertRaises(DispatchUncertain):
            self.execute()

    def test_non_success_http_status(self):

        self.box.exec.return_value.stdout = json.dumps({
            "url": HEALTH_URL,
            "status": 503,
        })

        with self.assertRaises(DispatchUncertain):
            self.execute()

    def test_boolean_status_rejected(self):

        self.box.exec.return_value.stdout = json.dumps({
            "url": HEALTH_URL,
            "status": True,
        })

        with self.assertRaises(DispatchUncertain):
            self.execute()

    def test_runtime_failure_not_retried(self):

        self.factory.side_effect = OSError(
            "runtime unavailable"
        )

        raw = self.signed()

        with self.assertRaises(DispatchUncertain):
            self.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.factory.assert_called_once()

    def test_running_event_loop_rejected(self):

        async def attempt():

            with self.assertRaises(AuthorizationBlocked):
                self.execute()

        asyncio.run(attempt())

        self.assert_no_runtime()

        # The rejected invocation did not consume
        # an otherwise usable authorization.
        self.execute()

        self.box.exec.assert_awaited_once()

    def test_signed_wrong_action_rejected(self):

        raw = self.signed(
            proposed_action={
                "type": "read_url",
                "target": "https://example.invalid",
            },
        )

        with self.assertRaises(AuthorizationBlocked):
            self.execute(raw)

        self.assert_no_runtime()

    def test_forged_signature_rejected(self):

        response = parse_response(self.signed())

        response["signature"] = base64.b64encode(
            bytes(64)
        ).decode("ascii")

        with self.assertRaises(AuthorizationBlocked):
            self.execute(canonical_json(response))

        self.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
