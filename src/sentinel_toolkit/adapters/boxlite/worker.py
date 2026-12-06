"""Private worker entrypoint for supervised health execution."""

import base64
import json
import sys

from pathlib import Path

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import DispatchUncertain

from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore

from sentinel_toolkit.verification.verifier import (
    TrustConfig,
    RequestContext,
)

from sentinel_toolkit.adapters.boxlite import health

from sentinel_toolkit.adapters.boxlite.supervisor import (
    MAX_WORKER_INPUT,
)


def _execute(payload):

    if (
        type(payload) is not dict
        or set(payload) != {
            "worker_id",
            "public_key_b64",
            "request_id",
            "agent_id",
            "raw_response",
            "replay_path",
            "replay_identity",
            "image",
        }
    ):
        raise ValueError("invalid worker input")

    raw = base64.b64decode(
        payload["raw_response"],
        validate=True,
    )

    trust = TrustConfig(
        worker_id=payload["worker_id"],
        public_key_b64=payload["public_key_b64"],
    )

    context = RequestContext.from_action(
        request_id=payload["request_id"],
        agent_id=payload["agent_id"],
        capability=health.CAPABILITY,
        action={
            "type": "read_url",
            "target": health.HEALTH_URL,
        },
    )

    identity = payload["replay_identity"]
    if (type(identity) is not list or len(identity) != 2
            or any(type(v) is not int or v < 0 for v in identity)):
        raise ValueError("invalid expected replay identity")
    store = SQLiteReplayStore(
        payload["replay_path"], expected_identity=tuple(identity)
    )

    adapter = health.BoxLiteHealthAdapter(
        trust=trust,
        replay_store=store,
        image=payload["image"],
    )

    # Independent verification and durable consumption
    # occur inside the existing adapter and guard.
    return adapter.execute(
        raw,
        context=context,
    )


def main():

    if len(sys.argv) != 2:
        return 2

    result_path = Path(sys.argv[1])

    try:
        raw = sys.stdin.buffer.read(
            MAX_WORKER_INPUT + 1
        )

        if len(raw) > MAX_WORKER_INPUT:
            raise ValueError("oversized worker input")

        payload = json.loads(raw)

        observation = _execute(payload)

        result = {
            "status": "success",
            "observation": observation,
        }

    except AuthorizationBlocked:
        result = {"status": "blocked"}

    except DispatchUncertain:
        result = {"status": "uncertain"}

    except Exception:
        result = {"status": "uncertain"}

    # Unknown BaseException, process abort and fatal
    # native failures deliberately remain process failures.

    try:
        with result_path.open(
            "x", encoding="utf-8"
        ) as output:

            json.dump(
                result,
                output,
                allow_nan=False,
            )

    except Exception:
        return 3

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
