"""Offline demonstration: synthetic signatures, temporary state, no networking."""
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sentinel_toolkit.errors import AuthorizationBlocked
from sentinel_toolkit.enforcement.guard import ExecutorGuard
from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore
from sentinel_toolkit.profiles.virtuals_v1 import SCHEMA_VERSION
from sentinel_toolkit.verification.codec import canonical_json, sha256_hex
from sentinel_toolkit.verification.verifier import RequestContext, TrustConfig

WORKER = "offline-demo-worker"
AGENT = "offline-demo-agent"
ACTION = {"type": "read_url", "target": "https://sentinelsca.com/health"}
CAPABILITY = "read_url:" + ACTION["target"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def context():
    return RequestContext.from_action(request_id=str(uuid4()), agent_id=AGENT,
                                      capability=CAPABILITY, action=ACTION)


def signed_decision(key, request, *, allow):
    now = datetime.now(timezone.utc)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "worker_id": WORKER,
        "request_id": request.request_id,
        "requesting_agent": AGENT,
        "agent_id": AGENT,
        "mode": "enforce",
        "proposed_action": ACTION,
        "capability_required": CAPABILITY,
        "capability_granted": allow,
        "decision": "allow" if allow else "deny",
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=120)).isoformat(),
        "execution_permit": "sentinel_permit_" + uuid4().hex if allow else None,
    }
    signed = canonical_json(payload)
    return canonical_json({
        **payload,
        "signed_fields": list(payload),
        "signature_alg": "Ed25519",
        "signature_payload_sha256": sha256_hex(signed),
        "signature": base64.b64encode(key.sign(signed)).decode("ascii"),
    })


def main():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw,
                                          serialization.PublicFormat.Raw)
    trust = TrustConfig(worker_id=WORKER,
                        public_key_b64=base64.b64encode(public).decode("ascii"))
    dispatched = []

    def simulated_dispatch(action_bytes, decision):
        require(action_bytes == canonical_json(ACTION), "Unexpected action")
        dispatched.append(decision.request_id)
        return {"execution": "SIMULATED_ONLY", "network_requests": 0}

    def expect_blocked(operation):
        try:
            operation()
        except AuthorizationBlocked:
            return
        raise RuntimeError("Expected authorization rejection")

    with TemporaryDirectory(prefix="sentinel-offline-demo-") as directory:
        database = Path(directory) / "replay.sqlite3"
        store = SQLiteReplayStore.initialize(database)
        guard = ExecutorGuard(trust=trust, replay_store=store,
                              dispatcher=simulated_dispatch)
        deny_context = context()
        deny = signed_decision(key, deny_context, allow=False)
        expect_blocked(lambda: guard.execute(deny, context=deny_context))
        require(not dispatched, "DENY reached dispatcher")
        print("SIGNED DENY: BLOCKED")

        allow_context = context()
        allow = signed_decision(key, allow_context, allow=True)
        observation = guard.execute(allow, context=allow_context)
        require(observation == {"execution": "SIMULATED_ONLY", "network_requests": 0},
                "Unexpected dispatch observation")
        require(dispatched == [allow_context.request_id], "Unexpected dispatch count")
        print("SIGNED ALLOW: SIMULATED DISPATCH")

        expect_blocked(lambda: guard.execute(allow, context=allow_context))
        require(len(dispatched) == 1, "Replay reached dispatcher")
        print("REPLAY: BLOCKED")

        reopened = ExecutorGuard(trust=trust, replay_store=SQLiteReplayStore(database),
                                 dispatcher=simulated_dispatch)
        expect_blocked(lambda: reopened.execute(allow, context=allow_context))
        require(len(dispatched) == 1, "Persistent replay reached dispatcher")
        print("PERSISTENT REPLAY: BLOCKED")
        print(json.dumps({"qualification": "OFFLINE_DEVELOPER_DEMO", "status": "PASS",
                          "simulated_dispatches": 1, "network_requests": 0,
                          "actual_runtime_workloads": 0, "production_credentials": 0,
                          "checks_passed": 4, "checks_expected": 4}, indent=2))
        print("OFFLINE DEVELOPER EXAMPLE: 4/4 PASS")


if __name__ == "__main__":
    main()
