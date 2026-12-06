# Sentinel Integration Toolkit

**Capability is not authority.**

Reference components for independently verifying signed authorization decisions before dispatching controlled workloads. The authority provider determines permission; the executor verifies and enforces the decision without embedding the provider's policy engine.

## Status

Version 0.1.0 is the initial toolkit version developed by Sentinel SCA LTD. The tested integration uses a specific Sentinel production authorization profile and fixed read-only BoxLite health workload. The toolkit is licensed under Apache-2.0.

## Runtime independence

The core verification and enforcement components do not require BoxLite. The offline example is the primary quickstart. The optional BoxLite adapter is an independently developed reference integration maintained by Sentinel SCA LTD using the existing Python SDK. It is not an official BoxLite integration, native adoption, partnership or endorsement.

## Architecture

```text
Application -> Authorization Client -> Signed Decision
    -> Independent Verification -> Atomic Replay Consumption
    -> Controlled Runtime Dispatch
```

Components include strict JSON and canonical serialization, Ed25519 verification, HTTPS transport, request/agent/action/capability binding, persistent SQLite replay protection, supervised BoxLite execution and guest-side expiry checks.

## Local development

Python 3.12 or later is required. Actual BoxLite execution requires a supported Linux/KVM environment; the offline example does not.

From a local source checkout:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python examples/local_authority_demo.py
```

The hardened implementation passed clean wheel and source installs with hash-locked dependencies on CPython 3.12 Linux x86-64, including the licensed packaging baseline in hosted CI. The commands above are convenience development commands, not hash-locked installs. See `ci/README.md` for the locked procedure. The demo generates an ephemeral synthetic signing key and temporary database. It does not contact the network or execute an actual workload.

Run the development suite:

```sh
PYTHONPATH=src python -m unittest discover -s tests/unit -v
```

The historical baseline passed 170 tests, including separate production qualification. The hardened pre-license candidate passed 191 unique tests across three installed environments (573 executions), plus an actual synthetic-authority BoxLite demonstration. Historical production evidence does not qualify the hardened build against production authority.

## Security scope

Only execution paths explicitly using the guard are controlled. Distributed replay protection, database rollback resistance, complete mediation and live revocation are not established. Authorization does not guarantee successful execution.

## Documentation

- [Developer guide](docs/DEVELOPER_GUIDE.md)
- [Independent reference integration — BoxLite runtime](docs/BOXLITE_QUICKSTART.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Trust boundary](docs/TRUST_BOUNDARY.md)
- [Qualification record](docs/QUALIFICATION.md)

The toolkit is separate from the proprietary Sentinel authorization service. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md). The proprietary Sentinel authorization service is not included in this toolkit license.
