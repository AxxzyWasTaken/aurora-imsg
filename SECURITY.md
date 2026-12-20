# Security Policy

## Supported Versions

Security fixes apply to the `main` branch and the latest tagged release.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on `https://github.com/ehmo/imsg/security/advisories/new`. Include:

- A clear description of the issue and affected module
- Steps or a minimal offline test case to reproduce the problem
- Any known impact on credential storage, cryptographic verification, or transport security

## Cryptographic and Credential Handling Guarantees

`imsg` enforces these invariants by design:

- **No silent downgrade:** If a peer advertises PQ3/Tetra and prekey verification fails, `imsg` skips that device instead of downgrading to classical encryption.
- **Forward secrecy on disk:** Initial Tetra chain keys are never written to `store.json`. Skipped keys are deleted immediately after consumption.
- **Pinned Apple Root CA:** GrandSlam and IDS HTTP clients pin to the embedded Apple Root CA with redirects disabled (`redirects(0)`).
- **Restrictive file permissions:** Every state, key, and certificate file is written atomically via temp file + rename with `0600` permissions on Unix.
