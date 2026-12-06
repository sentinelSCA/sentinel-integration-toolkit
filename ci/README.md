# Continuous integration

Linux x86-64, CPython 3.12. Run `bash ci/check.sh /absolute/new/workspace`.
An optional second argument is an existing verified wheelhouse directory;
otherwise the runner downloads the exact recorded wheel URLs and verifies
size and SHA-256 before installing. The four lock files are fixed inputs.
No dependency resolution against an external index is used during installation.
Pip is bootstrapped from the verified wheel in an environment without pip.
The source distribution is installed with locked build tools and no build
isolation; build-only tools are removed before the core inventory check.

The runner builds and reviews wheel and sdist, verifies installed module bytes,
checks dependency inventories, and executes the offline demo and 191 tests
per environment. Actual BoxLite workloads require separate operator qualification.
The licensed baseline passed hosted CI on December 6, 2026 (run 47640770296, commit 2938e3a446c02c803c066fc6dbc4e21f26d8be9b). Consult the workflow result for the current revision. The locked builder includes the approved toolkit license and legal notices and verifies their contents in both archives. The historical storage failure remains unresolved.
Locks establish recorded artifact identity, not independent publisher trust;
OS/native dependency security and hosted runner integrity are separate concerns.
