# Mode A+ Checklist: Elevated Cryptographic Threat (Recommended Current Posture — Dec 2026)

Execute Mode A+ under credible government advisories or frontier AI cryptanalysis disclosures without a confirmed practical break (ONCD/NSA/CISA, NSA PP-26-4956, UK NCSC, CIRG — December 2026). Mode A+ prepares everything required for instant Mode B failover **without** disrupting production authentication or triggering destructive kill-switches prematurely. Reference: Section 4.5 of [`PLAYBOOK.md`](../PLAYBOOK.md).

## 1. Urgent 256-Bit Curve & Signature Inventory (NSA PP-26-4956 Alignment)

- [ ] Completed full CBOM scan with `audit_status != "UNKNOWN"` covering all 256-bit curves and non-CNSA signatures: `P-256`, `X25519`, `Ed25519`, `secp256k1`, `BLS12-381`, `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ES256`/`ES256K`/`EdDSA` tokens, and `P-256` certificates.
- [ ] Prioritized signature-bearing surfaces (CAs, OIDC/SAML IdPs, SSH host/user keys, code/release signing, passkeys, firmware roots of trust) separately from HNDL KEX surfaces.

## 2. Highest Practical Parameter Sets (CIRG Alignment)

- [ ] On controlled internal links supporting OpenSSL 3.5+ / BoringSSL, prioritized `SecP384r1MLKEM1024` ahead of `X25519MLKEM768` (limiting temporary classical fallback strictly to `P-384`).
- [ ] Documented every endpoint still relying on `X25519MLKEM768` or `mlkem768x25519` (for example `rustls 0.23`, OpenSSH, `age`) with explicit awareness that if 256-bit curves weaken, confidentiality rests on `ML-KEM-768` alone.
- [ ] Preferred `P-384 + ML-DSA-87` or `P-384 + SLH-DSA-SHAKE-256s` (`AND`-verified) over `Ed25519` / `ML-DSA-44` for high-assurance roots and release signing where supported.

## 3. Pre-Staged Independent Emergency Root of Trust & Break-Glass

- [ ] Generated per-service 256-bit emergency PSKs offline (never shared across unrelated services) and stored them on isolated hardware/offline break-glass media ready for Mode B WireGuard/IPsec/`stunnel` activation.
- [ ] Established independent out-of-band operator verification channels and documented break-glass administrative procedures that do not depend on classical SSO/OIDC or public CAs.
- [ ] Captured and offline-signed verified `SHA-256`/`SHA-384`/`BLAKE3` digests of trusted build toolchains, base container images, and vendored dependency mirrors while existing roots of trust remain intact.

## 4. External Vendor, Cloud & Hardware Readiness

- [ ] Audited PQC and symmetric-wrapping readiness across cloud KMS/HSM providers (confirming symmetric KEK wrapping without `RSA-OAEP`).
- [ ] Audited IdP/SSO providers, CDN/WAF edges, and managed database providers for RFC 10024 TLS 1.3 support and PSK-tunnel encapsulation paths.
- [ ] Inventoried immutable hardware and firmware roots of trust (TPM, Secure Boot, UEFI/BMC firmware signing) per NSA PP-26-4956 and tracked vendor firmware update timelines.

## 5. Staging Failover Dry-Runs

- [ ] Tested Mode B WireGuard PSK / IPsec RFC 8784 PPK tunnel activation in staging and verified wire-level traffic encapsulation without downtime.
- [ ] Tested `dual-read` envelope re-encryption, rollback, and offline backup restore drills (including pure symmetric 256-bit AEAD backup recovery).
- [ ] Verified **no** destructive Mode B kill-switches or production auth invalidations were activated prematurely.
