# Security Model

Capability is not authority. The ability to execute does not establish permission.

## Trust assumptions

The model assumes an independently pinned authority signing identity, trusted application host and operator, untampered toolkit, trusted local filesystem and replay state, configured runtime dependencies, and appropriate host/guest wall-clock behavior. The runtime supervisor provides fault containment, not a security sandbox for malicious host code.

## Decision and dispatch

The tested profile binds the signed decision to worker, agent, request, action, capability, enforcement mode and validity interval. An acceptable execution permit is required. The permit identifier is embedded in the signed decision, not a separately signed token. The guard verifies the response, atomically consumes authorization and rechecks validity before dispatch. Only explicitly integrated execution paths are mediated.

## Replay domain

SQLite protects request and permit identifiers atomically in the configured worker namespace and shared local replay domain. Consumption persists across normal reopening. Failed or uncertain dispatch does not restore consumed authority.

Two limitations were reproduced experimentally: independent replay databases do not share claims, and restoring a historical snapshot can erase consumption state. Distributed replay protection and database rollback resistance are not supported claims.

## Timing and transport

The adapter checks authorization validity before dispatch and inside the fixed guest workload. Guest checks depend on its wall clock; independently verified synchronization and cancellation of already-started network operations are not established. The tested HTTPS transport validates TLS trust and identity, rejects redirects, bounds response size and strictly parses configured origin authority. The operator-configured HTTPS origin is trusted input, not an SSRF security boundary. Socket timeout is an inactivity timeout. TLS does not replace decision signature verification. Certificate pinning, revocation checking and an absolute network deadline are not qualified.

## Failure semantics

The hardened supervisor binds parent and worker to the intended replay database device/inode and checks persistent consumption before returning success. Result-file checks reject nonregular files and unsafe links. These checks assume a trusted local host and filesystem; they are not protection against adversarial filesystem races or cryptographic execution attestation. Linux memfd and waitid/WNOWAIT support best-effort same-group cleanup before reaping on abnormal, uncertain and timed-out execution. Exclusive child-reaping ownership is required; detached descendants, external reapers and external termination of the supervisor are not qualified. Worker timeout is not a hard end-to-end deadline. An uncertain result is not evidence that no side effect occurred.

## Exclusions

Complete host/guest mediation, malicious host administrator resistance, distributed replay, rollback resistance, independently verified guest clocks, live revocation, signed tenant/workforce binding, arbitrary runtime/workload support and independent counts of all microVM factory calls are not established. This is a reference integration, not an enterprise certification.

## Credentials and disclosure

Never publish API keys, signing private keys, usable execution permits, credential stores or private production replay databases. Production evidence and source disclosure remain subject to security and IP review.
