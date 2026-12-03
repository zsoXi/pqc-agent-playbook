# Database Cryptographic Audit Checklist

Use this checklist alongside Section 3 of [`PLAYBOOK.md`](../PLAYBOOK.md). Every **FAIL** item blocks sign-off until remediated or formally mitigated with an operator-approved compensating control.

## 1. Wire Transport

- [ ] No `sslmode=disable`, `sslmode=allow`, `sslmode=prefer`, or bare `sslmode=require` exists in application configs, connection pools, migration runners, or read replicas (`verify-full` required unless strictly local Unix socket or audited PSK tunnel). -> **FAIL**
- [ ] Database server enforces `ssl_min_protocol_version = 'TLSv1.3'` (or engine equivalent); TLS 1.2 and below are rejected. -> **FAIL**
- [ ] Native RFC 10024 PQC-hybrid KEX is configured (`ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768'` on PostgreSQL 18+ / OpenSSL 3.5+, preferring `SecP384r1MLKEM1024` on owned links) **OR** all DB traffic is encapsulated inside a private PSK-hardened tunnel (WireGuard with rotated 256-bit `PresharedKey`, IPsec IKEv2 PPK RFC 8784, or `stunnel` external PSK; note Envoy does not support TLS-PSK). -> **FAIL**
- [ ] In Rust applications (`sqlx`, `reqwest`, `tonic`), confirmed `tls-rustls-ring` is NOT used (`ring` lacks PQC KEX); switched to `tls-rustls-aws-lc-rs` (noting `rustls 0.23` negotiates `X25519MLKEM768` only) or terminated through OpenSSL 3.5+ / PSK tunnel. -> **FAIL**
- [ ] Verified the **actual application driver handshake** on the wire (not just `pg_stat_ssl`, which omits the negotiated KEX group, and not just standalone `openssl s_client`). -> **FAIL**
- [ ] Internal DB trust store pins a dedicated internal CA rather than trusting the public WebPKI root bundle. -> **WARN / HARDEN**

## 2. Authentication & Non-Contradictory PostgreSQL Rule

- [ ] PostgreSQL server TLS certificate uses **ECDSA P-384 (SHA-384)** so RFC 5929 `tls-server-end-point` channel binding works cleanly without `could not find digest for NID UNDEF` (do NOT pair a pure `ML-DSA` cert with `channel_binding=require` on unpatched PostgreSQL/libpq). -> **FAIL**
- [ ] PostgreSQL enforces `SCRAM-SHA-256` with client-side `channel_binding=require` (`scram-sha-256-plus`) and `require_auth=scram-sha-256`, using automatically rotated 256-bit machine-generated secrets. -> **FAIL**
- [ ] Under Mode B (assumed ECC compromise), database identity is protected by an **outer 256-bit PSK tunnel** rather than an incompatible pure `ML-DSA` cert on PostgreSQL. -> **FAIL (MODE B)**
- [ ] Database passwords, connection strings, and static credentials that traversed classical-only TLS are queued for rotation **strictly after** wire verification confirms PQC/PSK transport is active. -> **FLAG FOR ROTATION**

## 3. Data at Rest & Key-Committing Envelope Encryption

- [ ] All application-layer payload encryption uses 256-bit AEAD (`XChaCha20-Poly1305`, `AES-256-GCM-SIV`, or `AES-256-GCM` with per-record derived subkeys). -> **FAIL**
- [ ] Zero DEKs or KEKs are wrapped with `RSA-OAEP` or standalone classical ECC (`ECIES`/`X25519`); wrapping uses symmetric KEKs (`AES-256-KW` / AEAD) or hybrid `ML-KEM` / `FrodoKEM`. -> **FAIL**
- [ ] Encrypted columns/blobs store self-describing headers conforming to [`schemas/envelope-header.schema.json`](../schemas/envelope-header.schema.json). -> **WARN / REFACTOR**
- [ ] Immutable header fields (`v`, `alg`, `kdf`, `kek_id`, `salt`) and record context (`tenant_id`, `table`, `column`, `record_id`) are authenticated as AEAD AAD. -> **FAIL**
- [ ] High-volume `AES-256-GCM` tables and multi-tenant key stores use per-record 256-bit `salt` subkey derivation (`BLAKE3` / `HKDF-SHA384`) and a 256-bit `key_commitment` tag (or audited CTX construction) verified in constant time before decryption. *(For single-tenant tables already using `XChaCha20-Poly1305` with AAD-bound headers, `key_commitment` is optional hardening rather than a hard failure.)* -> **FAIL (MULTI-TENANT / AES-GCM) / WARN (SINGLE-TENANT XCHACHA20)**
- [ ] Sensitive PII, credentials, and user secret stores are encrypted at the application layer rather than relying solely on cloud volume encryption. -> **WARN / HARDEN**

## 4. Backups, WAL, Replication, and Audit Logs

- [ ] Backup scripts do **not** use classical RSA/GPG or legacy X25519-only `age` (`< v1.3`). Mode A/A+ uses `age` v1.4+ `mlkem768x25519` (`age1pq1...`) or symmetric AEAD; Mode B uses pure symmetric 256-bit AEAD with an offline/HSM KEK. -> **FAIL**
- [ ] Backup scripts never pass database passwords in CLI arguments (`ps` exposure; use `PGPASSFILE` / `libpq` env vars) and write atomically via `mktemp` + `trap` + `mv`. -> **FAIL**
- [ ] Primary-to-replica WAL streaming, logical replication, and CDC pipelines enforce the exact same PQC-hybrid TLS 1.3 or PSK-tunnel rules as application queries. -> **FAIL**
- [ ] Automated restore drills verify decryptability and integrity of encrypted backups. -> **WARN / HARDEN**
- [ ] Immutable compliance audit logs use stateless hash-based signatures (`SLH-DSA`, FIPS 205) or externally anchored keyed `BLAKE3` hash chains rather than standalone RSA/ECDSA. -> **WARN / MIGRATE**
