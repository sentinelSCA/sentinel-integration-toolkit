# Developer Guide

## Integration lifecycle

Construct the exact proposed action and a unique request identifier. Bind the request to the intended agent and capability. Request an enforce-mode authorization decision, verify it against independently configured trust, atomically consume the authorization, then dispatch only the bound action. Never automatically retry a blocked or uncertain authorization.

## Request context

```python
from uuid import uuid4
from sentinel_toolkit.verification.verifier import RequestContext

url = "https://sentinelsca.com/health"
context = RequestContext.from_action(
    request_id=str(uuid4()),
    agent_id="configured-agent",
    capability="read_url:" + url,
    action={"type": "read_url", "target": url},
)
```

The context snapshots canonical action bytes. Do not substitute an action after authorization.

## Trust and transport

The following snippets use values supplied by the operator, not literal credentials:

```python
from sentinel_toolkit.verification.verifier import TrustConfig
from sentinel_toolkit.client.transport import AuthorizationClient

trust = TrustConfig(
    worker_id=trusted_worker_id,
    public_key_b64=trusted_public_key,
)
client = AuthorizationClient(
    base_url=configured_origin,
    api_key=authorized_api_key,
    timeout=8,
)
raw_response = client.request_decision(
    context=context, workforce_id=configured_workforce,
)
```

Obtain the worker identity and signing key from an independently authenticated administrative channel, never from the unverified response. The transport uses HTTPS by default, rejects redirects and disables implicit proxies. A socket timeout is not an absolute network deadline. Returned bytes are not execution authority. Keep API keys out of source, logs and guests.

## Persistent replay state

```python
from pathlib import Path
from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore

# The directory must already exist, owned by the operator, mode 0700.
database = Path("/private/toolkit-state/replay.sqlite3")
store = SQLiteReplayStore.initialize(database)  # First time only.
# On subsequent runs, reopen instead of initializing:
store = SQLiteReplayStore(database)
```

Never silently recreate missing state. All cooperating executors must use the intended shared replay database. Independent databases do not share consumption records.

## Supervised BoxLite reference adapter

```python
from sentinel_toolkit.adapters.boxlite.supervisor import (
    SupervisedBoxLiteHealthAdapter,
)
adapter = SupervisedBoxLiteHealthAdapter(
    trust=trust,
    replay_path=database,
    image=approved_digest_pinned_image,
    worker_timeout=120,
)
observation = adapter.execute(raw_response, context=context)
```

The adapter supports only the fixed read-only HTTPS health workload, using a supported digest-pinned Python image. It is not an arbitrary command or URL executor. Install the optional BoxLite dependency and use a functional KVM environment for actual runtime execution. The worker independently verifies and consumes authorization before dispatch. The hardened supervisor checks database identity and persistent consumption on success. The Linux supervisor requires memfd, waitid/WNOWAIT and exclusive child-reaping ownership. See the security model for best-effort cleanup and trusted-host limits. Do not invoke private dispatch methods directly. These snippets are illustrative; a clean installation and live developer quickstart are separately qualified.

## Outcomes

`AuthorizationBlocked`: controlled execution rejected. `DispatchUncertain`: completion could not be established; execution or authorization consumption may already have occurred. A successful observation is an accepted runtime result. Reconcile state before requesting new authority after an uncertain outcome.

## Offline example

```sh
PYTHONPATH=src python examples/local_authority_demo.py
```

This example uses synthetic signed decisions, temporary replay state and a simulated dispatcher.

## Extension requirements

Each new adapter needs an exact action representation, capability mapping, trust profile, controlled dispatch boundary, replay domain, failure semantics, runtime assumptions and positive/negative qualification. Do not generalize the existing qualification to another runtime or workload without evidence.
