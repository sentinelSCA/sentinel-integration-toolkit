# Qualification Record

Version 0.1.0 qualification history. Historical engineering and production checkpoint: December 5, 2026. The table below describes that original implementation, not the hardened release candidate.

| Component | Passed | Expected |
|---|---:|---:|
| Canonical serialization | 18 | 18 |
| Cryptographic verification | 32 | 32 |
| Authorization client | 18 | 18 |
| Execution guard | 20 | 20 |
| Persistent replay | 20 | 20 |
| BoxLite adapter | 18 | 18 |
| Native panic handling | 8 | 8 |
| Runtime supervision | 12 | 12 |
| Concurrent enforcement | 6 | 6 |
| Actual TLS transport | 12 | 12 |
| Guest deadline | 6 | 6 |
| **Total** | **170** | **170** |

Separate historical synthetic supervised runtime: 9/9 passed. Four competing workers produced one successful observation, three blocked outcomes and one consumed authorization. Persistent replay was blocked. Runtime: BoxLite 0.16.1.

Production protocol: 2/2 passed (authentic signed DENY and ALLOW; no workload). Production execution: 4/4 passed (authentic DENY blocked, authentic ALLOW followed by successful supervised fixed health workload, valid authorization replay blocked, persistent replay through a fresh supervisor blocked). Guest HTTP observation: 200. Four distinct authorization requests across both production stages.

## Evidence scope

Internal qualification, not independent certification or formal BoxLite endorsement. Historical raw signed decisions were not retained for retrospective cryptographic verification. Phase 9C verified evidence fingerprints, observation consistency and persistent consumption state. Exact microVM factory invocation counts were not independently instrumented during production qualification.

## Negative findings

Separate replay databases do not share consumption state. Historical database restoration can allow reuse of consumed authorization. Both were reproduced; neither is a passing security-control test. Failed harness attempts are retained privately.

## Hardened candidate (December 5–6, 2026)

R1 added eight supervisor tests (178 total), R2 added eight origin tests (186 total), and R3 added five lifecycle tests (191 total). R4 qualified ten exact dependency wheels and four hash locks on CPython 3.12 Linux x86-64. Fresh OSV queries for those ten versions returned no active matches at that time. This does not cover all native or OS vulnerabilities. R5A passed the 191-test suite in three installed environments (573 executions), with four offline example checks in each. Hosted CI was not executed during R5A.

R5B on December 6 qualified one actual BoxLite fixed health workload under synthetic ephemeral Ed25519 authority: DENY blocked, ALLOW returned HTTP 200, valid replay blocked, persistent replay blocked. One consumed authorization and database integrity were reported; no automatic retries or production authorization requests. Runtime factory calls were not independently instrumented. This is not hardened production qualification. The historical intermittent BoxLite storage initialization failure remains unresolved.

## Licensed packaging baseline (December 6, 2026)

The licensed baseline passed 191 unique tests in three fresh installed environments (573 executions), 12 offline example checks, and archive and installed license verification, both locally and in GitHub Actions run 47640770296 (attempt 1, commit `2938e3a446c02c803c066fc6dbc4e21f26d8be9b`). Hosted CI downloaded and verified ten locked dependency wheels. Hosted CI did not execute a real microVM. All 20 runtime modules in the licensed baseline matched those in the retained successful R5B installation. The baseline evidence applies to that commit; consult the CI result for any later source revision.

These are internal qualification results, not an independent audit or a guarantee of runtime availability. The toolkit is licensed under Apache-2.0; the proprietary authorization service is separate.
