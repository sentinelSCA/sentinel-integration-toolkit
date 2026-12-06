# Independent reference integration — BoxLite runtime

This optional adapter is developed and maintained by Sentinel SCA LTD. It uses BoxLite through its public Python SDK and is not an official BoxLite integration, partnership, endorsement or native product adoption. The toolkit core is runtime-independent.

Private v0.1.0 release-preparation candidate. This example uses a real BoxLite runtime with a synthetic, ephemeral Ed25519 authority. It does not request production authorization, use API credentials or establish a production trust identity. Unlike the offline example, it performs a real HTTPS GET to the fixed `https://sentinelsca.com/health` endpoint and may pull the digest-pinned Python image.

## Requirements

- Python 3.12 or later, BoxLite 0.16.1, compatible Linux host with memfd and waitid/WNOWAIT support, exclusive worker child-reaping ownership, and functional KVM access for the executing user.
- Network access for the health endpoint and any required image download.
- A trusted host, dependency environment, private replay directory and appropriate host/guest clocks.

No Sentinel account or production API key is required. Do not run with elevated privileges just to bypass a KVM permission failure. Consult your host administrator and runtime documentation.

From a local source checkout in a new environment (the editable install below is not hash locked; see `ci/README.md` in the source repository for locked CI):

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[boxlite]'
python examples/boxlite_health_demo.py
```

If you already have a compatible environment with BoxLite and cryptography installed, you may run from the checkout using `PYTHONPATH=src python examples/boxlite_health_demo.py`. The supervisor uses the same Python interpreter as the example. The example requires both example files in the same directory.

## Expected result

- Signed synthetic DENY is blocked.
- Signed synthetic ALLOW returns a successful actual BoxLite health observation.
- Reusing the still-valid authorization is blocked.
- Reopening the replay database through a fresh supervisor preserves replay rejection.

The example uses the previously qualified Linux/amd64 Python manifest digest, `python@sha256:3c5426211a36454d7a58b31e306cfefaac2c63b016e9f1a067b652ec602a4d15`. The manifest digest is not a publisher signature or a general image security attestation. Review and approve images according to your own supply-chain policy.

An intermittent historical storage initialization error remains unresolved despite later successful runs. A slow initial image download may outlast the 120-second synthetic authorization window. A network failure, unavailable KVM or expired authority can prevent success. Do not extend an existing authorization or automatically retry an uncertain dispatch. Investigate before starting a fresh demonstration.

## Integrating your authority provider

See the [developer guide](DEVELOPER_GUIDE.md) for the request context, HTTPS authorization client and independently configured worker identity and Ed25519 public key. The production integration obtains raw decision bytes from that client, then passes them with the original request context to the supervised adapter. The demo's synthetic signing helper is not a production authority provider.

Use a durable, private replay database for real integrations, shared by the cooperating executors. The temporary database in this demo is for isolated synthetic experiments only. Do not delete, restore or silently recreate real consumption state. See the [security model](SECURITY_MODEL.md) for limitations, including independent replay domains, rollback, guest timing and incomplete mediation.

The adapter is intentionally limited to one fixed read-only health workload. It does not provide arbitrary command, URL or general runtime authorization. These results do not establish a formal BoxLite partnership or independent certification.
