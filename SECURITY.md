# Security Policy

## Reporting an Issue

If you find a cryptographic error, an unsafe configuration example, or a vulnerability in the scanner script in this repository, please report it privately before opening a public issue.

Email `zxdubx@gmail.com` with:

- The affected file and section or line number.
- A description of the security issue, downgrade vector, or incorrect cryptographic assumption.
- References to relevant standards, advisories, or proof-of-concept steps where applicable.

## Scope

In scope:

- Cryptographic recommendations in `PLAYBOOK.md`, `skills/`, or `checklists/` that introduce weak primitives, downgrade paths, nonce reuse, missing AAD authentication, or broken fallback logic.
- Insecure defaults or syntax errors in `examples/`.
- Bugs in `tools/cbom_scan.py` that silently miss high-risk cryptographic primitives or crash on valid repositories.

Out of scope:

- Standard operational trade-offs explicitly documented in `PLAYBOOK.md` (for example, TLS 1.3 browser cipher suite constraints or managed database limitations requiring tunnel encapsulation).

## Supported Versions

Only the latest commit on the `main` branch is maintained.
