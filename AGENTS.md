# Autonomous Agent Instructions

This repository contains a structured, machine-checkable specification and static CBOM tooling for auditing, hardening, and migrating codebases and infrastructure toward post-quantum and cryptographic resilience.

## Reading Order for Agents

1. Read `skills/pqc-migration/SKILL.md` for the concise execution loop and safety guardrails.
2. Read `PLAYBOOK.md` for the full v1.1.0 specification (December 2026 context, timelines, database hardening, Mode A / Mode A+ / Mode B, targeted compromise pivots, and non-NSA alternatives).
3. Use `schemas/cbom.schema.json` (v1.1.0) and `schemas/envelope-header.schema.json` when emitting audit reports or designing key-committing AEAD ciphertext envelopes.
4. Consult `checklists/` for task-scoped verification steps and `examples/` for verified reference configurations.

## Non-Negotiable Safety Rules

- **Audit before editing:** Generate a CBOM (`tools/cbom_scan.py`) with explicit `audit_status` (`PASS`, `FAIL`, `UNKNOWN`) and `coverage` before modifying any cryptographic code, TLS config, or database settings.
- **Never roll custom crypto primitives or custom TLS handshakes:** Use audited, standard libraries and vetted KEM combiners. Never implement architectural target profiles from Section 7.2 by hand.
- **Separate confidentiality (KEX) from authentication (identity):** Never mark an active-MITM check passed solely because hybrid KEX negotiated while server or client authentication relies on a compromised classical key.
- **Never rotate or delete keys before verifying transport and decryptability:** In Mode B, verify PSK/PQC transport on the wire **before** rotating passwords or KEKs; enforce dual-read / staged cutover for data at rest.
- **Never leak secrets:** Keep private keys, preshared keys, passwords, and production certificates out of git, CBOM outputs, CLI arguments (`ps`), and logs.
- **Require human approval** before executing Mode B kill-switches, invalidating active production sessions, rotating live credentials, or dropping public classical fallbacks.
