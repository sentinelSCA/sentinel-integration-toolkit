# Third-party dependencies and notices

The toolkit distributions do not bundle third-party dependency wheels or guest images. Dependencies are obtained separately. Their licenses, copyright notices and any applicable redistribution conditions remain in force. The following is the declared-license inventory of the qualified dependency artifacts, not an exhaustive native or vendored component inventory.

| Package | Qualified version | Declared license |
|---|---|---|
| boxlite | 0.16.1 | Apache-2.0 |
| build | 1.6.1 | MIT |
| cffi | 2.1.1 | MIT-0 |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pip | 26.3 | MIT |
| pycparser | 3.12 | BSD-3-Clause |
| pyproject_hooks | 1.3.3 | MIT |
| setuptools | 84.2.1 | MIT |
| wheel | 0.48.0 | MIT |

BoxLite is an optional, independently developed reference integration using its public SDK; no partnership or endorsement is implied. The inspected BoxLite 0.16.1 wheel declared Apache-2.0 but no license/notice member was detected by the inventory. Its exact upstream release notices and bundled/native obligations require review before any redistribution of that dependency.

Upstream sources: https://github.com/boxlite-ai/boxlite and the version-specific project records at https://pypi.org/. The dependency inventory is not legal clearance. The toolkit license does not relicense third-party dependencies, guest images, proprietary Sentinel Core, or company trademarks.

Upstream BoxLite notices describe a mixed-license repository: Apache-2.0 core and SDKs; Daytona-derived applications containing AGPL-3.0 and Apache-2.0 components; BSD-3-Clause virtio-fs adaptations from libkrun/Chromium OS; and MIT-licensed xterm.js and addon-fit. The toolkit uses the public SDK interface and does not redistribute these sources, dependency binaries or guest images. Upstream license and NOTICE files remain applicable to the upstream materials. Exact binary-to-source provenance and native/vendored component obligations have not been independently verified. No permission to redistribute third-party binaries is granted by this notice.
