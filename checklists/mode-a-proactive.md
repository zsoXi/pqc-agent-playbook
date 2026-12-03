# Mode A Checklist: Proactive Readiness (Standard Baseline)

Execute this baseline across repositories and infrastructure to neutralize Harvest Now, Decrypt Later (HNDL) and establish crypto-agility ahead of CNSA 2.0 (2027/2030/2033/2035) and NIST IR 8547 (2030/2035) deadlines. Reference: Section 4 of [`PLAYBOOK.md`](../PLAYBOOK.md).

## Inventory & Planning

- [ ] Generated CBOM via `tools/cbom_scan.py` conforming to [`schemas/cbom.schema.json`](../schemas/cbom.schema.json) (v1.1.0) and confirmed zero unexpected skipped files (`coverage`).
- [ ] Classified every discovered primitive using `PLAYBOOK.md` Section 1.4.
- [ ] Verified no greenfield component selects `Classic McEliece` (Sep/Oct 2026 BSI statement) or 128-bit AEAD (`AES-128`, `Ascon-AEAD128`) for server/database workloads.
- [ ] Audited Rust dependencies for `tls-rustls-ring` and `native-tls` linked against OpenSSL `< 3.5`.

## Transport & Edge

- [ ] Disabled TLS 1.2 and below on all public edges, CDNs, load balancers, and internal RPC/DB links.
- [ ] Enabled RFC 10024 hybrid KEX (`SecP384r1MLKEM1024` preferred on owned internal links; `X25519MLKEM768` on public browser edges and `rustls 0.23` clients).
- [ ] Added telemetry and alerting on any live handshake negotiating classical-only RSA or ECC groups.
- [ ] Upgraded OpenSSH to `10.0+` enforcing `mlkem768x25519-sha256` KEX; evaluated OpenSSH `10.6+` (`ssh-mldsa44-ed25519`) after verifying `ssh -Q key` and `sshd -t`.
- [ ] Encapsulated any database or legacy service lacking native PQC TLS 1.3 inside a private tunnel with rotated 256-bit PSKs (WireGuard `PresharedKey`, IPsec IKEv2 PPK RFC 8784, or `stunnel` external PSK).

## Data at Rest & Crypto-Agility

- [ ] Isolated cryptographic primitives behind swappable interfaces with versioned algorithm registries.
- [ ] Enforced self-describing ciphertext headers ([`schemas/envelope-header.schema.json`](../schemas/envelope-header.schema.json)) with AEAD AAD binding (`header + record context`), per-record `salt` subkey derivation, and 256-bit key commitment.
- [ ] Replaced `RSA-OAEP` and classical ECC key wrapping in KMS, secret managers, and backups with symmetric KEK wrapping or hybrid `ML-KEM` / `FrodoKEM`.
- [ ] Migrated encrypted backups to `age` v1.4+ (`mlkem768x25519`, atomic staging, `PGPASSFILE`) or pure symmetric 256-bit AEAD, verified by restore drills.

## Authentication & Signatures

- [ ] Migrated single-domain internal service tokens to `PASETO v4.local`, keyed `BLAKE3`, or `HMAC-SHA384` (never sharing symmetric signing keys across untrusted verifiers); planned hybrid PQC signatures (`P-384 + ML-DSA-87` / `SLH-DSA`, `AND`-verified) for multi-verifier/federated tokens.
- [ ] Confirmed zero shared asymmetric/symmetric JWT verifiers and explicit rejection of `alg: none`.
- [ ] Retained phishing-resistant WebAuthn/Passkeys for interactive user authentication (no premature downgrade to phishable password + TOTP).
- [ ] Implemented `AND`-verified dual signing (`P-384` paired with `ML-DSA-87` or `SLH-DSA-SHAKE-256s`) for internal CAs, release artifacts, and immutable audit logs.
- [ ] Pinned container base images and CI toolchains by `SHA-256` / `BLAKE3` digest (`@sha256:...`).
