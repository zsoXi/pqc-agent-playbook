---
name: pqc-migration
description: Audit, harden, and migrate codebases, databases, TLS transport, authentication, backups, and key management for post-quantum and cryptographic resilience. Use before touching TLS configs, database pools, envelope encryption, KMS wrapping, JWTs, SSH configs, or backup encryption scripts.
---

# Post-Quantum & Cryptographic Migration Skill

Use this skill when auditing or refactoring any cryptographic primitive, TLS configuration, database connection, authentication token, backup job, or key-wrapping flow.

The authoritative specification lives in `PLAYBOOK.md` (v1.1.0). Follow this working loop strictly.

## Non-Negotiable Guardrails

1. **CBOM first (with coverage).** Never edit crypto, TLS, or DB settings before running a CBOM inventory matching `schemas/cbom.schema.json` (v1.1.0). Treat `UNKNOWN` (skipped files) as incomplete, never `PASS`.
2. **Never roll custom crypto or custom handshakes.** Use audited libraries and standardized hybrid combiners (RFC 10024; vetted KEM combiners binding PK + CT + domain separators, never raw XOR). Never hand-roll the Section 7.2 architectural target profile.
3. **Separate confidentiality from authentication.** Negotiating `X25519MLKEM768` protects confidentiality only; it never proves active-MITM resistance when authentication relies on classical RSA/ECC.
4. **Never rotate or delete keys before verifying transport and decryptability.** Verify PSK/PQC transport on the wire before rotating credentials; use expand-and-contract (`dual-read / write-new -> backfill -> verify -> cutover -> revoke`) for data at rest.
5. **Never leak secrets.** Keep private keys, PSKs, passwords, and certs out of git, CBOM outputs, CLI arguments (`ps`), and logs.
6. **Require explicit human approval** before executing Mode B kill-switches, invalidating active sessions, rotating production credentials, or dropping classical fallback on public endpoints.

## Step 1: Inventory (CBOM)

Run the static scanner against the repository:

```sh
python3 tools/cbom_scan.py <repo-path> --output cbom-report.json
```

Verify coverage of:
- Dependency manifests and Rust TLS providers (`Cargo.toml`, `Cargo.lock` — flag `tls-rustls-ring`, `ring`, `native-tls`, `rsa`, `ed25519-dalek`, `tweetnacl`, `elliptic`, `secp256k1`, `jsonwebtoken`, `jose`).
- Direct source imports (`ed25519_dalek`, `x25519_dalek`, `rsa::Oaep`, `p256::`, `k256::`, `crypto/rsa`, `crypto/ecdsa`).
- IaC, proxies, SSH, and DB configs (`sslmode`, `ssl_groups`, `ssl_ecdh_curve`, `tls_private_key`, `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ES256K`, `BLS12-381`).
- Certificates, key files, backup scripts (`gpg`, `age`), plus manual inventory of cloud KMS/HSM, IdP/SSO, CDN, and hardware/firmware roots of trust.

## Step 2: Select Operational Mode

- **Mode A (Proactive Readiness):** Standard baseline migration. Follow `checklists/mode-a-proactive.md`.
- **Mode A+ (Elevated Cryptographic Threat — Recommended Current Posture as of Dec 2026):** Urgent 256-bit signature/curve inventory, highest practical PQC parameters, pre-staged offline PSKs and break-glass roots, vendor/firmware audits, and failover dry-runs without disrupting production auth. Follow `checklists/mode-a-plus-elevated.md`.
- **Mode B (Targeted Active Compromise — Emergency Only):** Execute only on confirmed practical break of a specific family (RSA, classical ECC, **module-lattice PQC**, symmetric, or root-of-trust) and with explicit operator approval. Follow `checklists/mode-b-active-compromise.md`.

## Step 3: Database Hardening (Priority Zero)

Follow `checklists/database-audit.md` across all five layers without self-contradiction:
1. **Wire transport:** Enforce `TLSv1.3` minimum, `sslmode=verify-full`, and RFC 10024 hybrid KEX (`SecP384r1MLKEM1024:X25519MLKEM768` on PostgreSQL 18+ / OpenSSL 3.5+). In Rust (`sqlx`, `reqwest`, `tonic`), switch away from `tls-rustls-ring` to `tls-rustls-aws-lc-rs` (note: `rustls 0.23` exposes `X25519MLKEM768` only). If managed DB/driver lacks native PQC, encapsulate inside WireGuard with rotated 256-bit `PresharedKey`, IPsec IKEv2 PPK (RFC 8784), or `stunnel` external PSK (not Envoy, which does not support TLS-PSK).
2. **Authentication (Non-Contradictory PostgreSQL Rule):** Keep the PostgreSQL server cert on **ECDSA P-384 (SHA-384)** so `channel_binding=require` (`scram-sha-256-plus`, RFC 5929) works without `NID UNDEF`. Do NOT put a pure `ML-DSA` cert on PostgreSQL while enforcing `channel_binding=require`; in Mode B, protect DB identity with an outer PSK tunnel.
3. **Wire verification:** Remember `pg_stat_ssl` reports TLS version and cipher ONLY, not the negotiated KEX group. Verify the actual application driver handshake in addition to `openssl s_client -starttls postgres`.
4. **Data at rest:** Replace `RSA-OAEP`/ECC wrapping with symmetric KEKs or hybrid `ML-KEM`/`FrodoKEM`. Use `schemas/envelope-header.schema.json` with mandatory AAD binding (`header + tenant/table/col/row`); add per-record 256-bit `salt` subkey derivation and 256-bit `key_commitment` (via `BLAKE3` / `HKDF-SHA384` or CTX) on multi-tenant stores and high-volume `AES-256-GCM` tables.
5. **Backups & replication:** Use `age` v1.4+ (`mlkem768x25519`, `age1pq1...`) in Mode A/A+ or pure symmetric 256-bit AEAD with offline/HSM KEK in Mode B. Never pass DB passwords on the CLI (`ps` exposure); write atomically via `mktemp` + `mv`. Apply identical transport hardening to WAL replication and CDC.

## Step 4: Auth, SSH, and Signatures

- **Tokens:** Use symmetric MACs (`PASETO v4.local`, keyed `BLAKE3`, `HMAC-SHA384`) **only** inside a single trust domain (every verifier can forge tokens). Use `AND`-verified hybrid PQC signatures (`P-384 + ML-DSA-87` or `SLH-DSA`) for multi-verifier/federated tokens. Never mix asymmetric/symmetric JWT validators; reject `alg: none`.
- **User auth:** Keep phishing-resistant WebAuthn/Passkeys in Mode A and Mode A+. Reserve `Argon2id + TOTP` strictly for Mode B break-glass over PSK-bound VPN/admin channels.
- **SSH:** Require OpenSSH `10.0+` with `mlkem768x25519-sha256` KEX. Hybrid host/user keys (`ssh-mldsa44-ed25519`) require **OpenSSH `10.6+`** (verify `ssh -Q key` and `sshd -t` first; regenerate incompatible `10.4`/`10.5` `@openssh.com` keys). On `< 10.6` or in Mode B, wrap SSH in a PSK tunnel.
- **Hybrid signature policy:** Always enforce **`AND`** verification (both signatures valid); reject `OR` and guard against signature stripping.

## Step 5: Verify & Report

1. Re-run `tools/cbom_scan.py` and confirm `audit_status == "PASS"` for in-scope code (zero unresolved `CRITICAL`/`HIGH` findings and zero skipped files).
2. Verify actual application handshakes on the wire (confidentiality and authentication separately) and decryptability/rollback tests for envelope changes.
3. Report exact files changed, remaining ecosystem caveats, and credentials queued for post-hardening rotation.
