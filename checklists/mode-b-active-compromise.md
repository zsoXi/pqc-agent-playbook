# Mode B Checklist: Targeted Active Compromise Emergency Protocol

> **WARNING:** Execute Mode B **only** upon confirmed practical cryptanalysis against a specific cryptographic family, and **only with explicit operator approval** for destructive cutovers. Scope actions strictly to the compromised family using Section 5.1 of [`PLAYBOOK.md`](../PLAYBOOK.md).

## 0. Scope the Compromised Family

- [ ] Identified which family is confirmed compromised: `[ ] RSA` / `[ ] 256-bit or Classical ECC` / `[ ] Module-Lattice PQC (ML-KEM / ML-DSA)` / `[ ] Symmetric` / `[ ] Root of Trust / CA`.
- [ ] Confirmed operator approval for Mode B activation and selected the matching pivot row from `PLAYBOOK.md` Section 5.1 (for example, if module-lattices are compromised, pivot to `SLH-DSA` + PSK + `FrodoKEM`/`HQC`, NOT `ML-KEM`/`ML-DSA`).

## 1. Containment & Authenticated PSK Transport (Confidentiality AND Identity)

- [ ] Loaded **pre-staged** out-of-band 256-bit emergency PSKs (never transmitted over a compromised channel, isolated per service).
- [ ] Activated PSK transport binding via WireGuard `PresharedKey`, IPsec IKEv2 PPK (RFC 8784), or `stunnel` external PSK (`options = NO_TICKET`; note Envoy does not support external TLS-PSK).
- [ ] Verified **both** confidentiality and authentication on the wire for every critical internal and database link (confirming PQC KEX alone was NOT treated as active-MITM authentication if classical certs are compromised).
- [ ] For PostgreSQL under ECC compromise: encapsulated DB connections inside the outer PSK tunnel rather than installing an incompatible pure `ML-DSA` cert against `channel_binding=require`.

> **HARD BLOCKING GATE:** Do **NOT** proceed to Step 2 or Step 3 until Step 1 wire verification passes for every link carrying credentials. Rotating passwords or KEKs over an unhardened channel immediately burns the new secrets.

## 2. Emergency Authentication & Session Purge

- [ ] Invalidated active session tokens signed by the compromised family and disabled untrusted external JWKS validators.
- [ ] If classical OIDC/SSH/WebAuthn are compromised, switched privileged operator access to break-glass `Argon2id` + symmetric `HMAC`/`TOTP` **strictly inside PSK-bound VPN/admin tunnels** (mitigating password/TOTP phishing exposure).
- [ ] Enforced classical fallback kill-switch: hard-drop connections attempting compromised algorithms without PSK or uncompromised PQC protection.

## 3. Post-Hardening Secret Rotation & Envelope Re-Encryption

- [ ] Rotated database passwords (`SCRAM-SHA-256`), replication credentials, CDC secrets, static API keys, and session secrets **strictly after** Step 1 gate verification passed.
- [ ] For data at rest: enabled `dual-read` (`v1 + v2`), re-wrapped DEKs / backfilled ciphertexts under uncompromised symmetric/PQC KEKs, verified 100% decryptability and rollback, and only then revoked legacy KEKs.

## 4. Pure Symmetric Backups, Supply Chain Freeze & Hash-Based Roots

- [ ] Switched database backups to **pure symmetric 256-bit AEAD** (`XChaCha20-Poly1305` / `AES-256-GCM`) under offline/HSM-held symmetric KEKs (removing reliance on both classical ECC and lattices at rest).
- [ ] Froze package registries, build toolchains, and container images (`@sha256:...`) to offline vendored mirrors verified strictly against **pre-staged** `SHA-256`/`SHA-384`/`BLAKE3` digests.
- [ ] Replaced compromised asymmetric root-of-trust checks for code execution and firmware with pure hash-based `SLH-DSA` (FIPS 205), `LMS`, or `XMSS` signatures (or `AND`-verified uncompromised hybrids).
- [ ] Verified application-layer E2E encryption (`XChaCha20-Poly1305` / `AES-256-GCM` with AAD binding and key commitment) under locally controlled symmetric keys, treating public DNS, BGP, and compromised hardware roots as untrusted.
