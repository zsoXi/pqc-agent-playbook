# Post-Quantum & Cryptographic Resilience Playbook for Autonomous Agents

> **Specification Version:** 1.1.0 (Last verified: December 3, 2026)
> **Target Audience:** Autonomous coding agents, infrastructure-as-code (IaC) auditors, DevSecOps pipelines, and security engineers.
> **Purpose:** Structured, machine-checkable specification for auditing, hardening, and migrating databases, transport layers, authentication systems, backups, and key management infrastructures against both quantum (Shor/Grover) and AI-assisted classical or quantum cryptanalysis.

---

## 0. Autonomous Agent Execution Guardrails

Before executing any directive in this playbook, an autonomous agent **MUST** enforce these non-negotiable operational safeguards:

1. **CBOM First, Refactor Second:** Never modify cryptographic code, TLS policies, or database connection parameters without first producing a Cryptographic Bill of Materials (CBOM) validated against [`schemas/cbom.schema.json`](schemas/cbom.schema.json) with explicit scan coverage (`PASS`, `FAIL`, or `UNKNOWN`). An `UNKNOWN` or incomplete scan never certifies compliance.
2. **Never Roll Custom Primitives or Custom Handshakes:** Agents must never implement cryptographic primitives, curve arithmetic, padding schemes, or custom TLS/key-exchange protocols from scratch. Use audited libraries and standardized hybrid combiners (such as RFC 10024 for TLS 1.3 or vetted KEM combiners that bind public keys, ciphertexts, and domain separators in a KDF, never raw XOR). Architectural reference profiles in Section 7 that lack an audited drop-in implementation must never be hand-rolled by an agent.
3. **Staged Cutover & Dual-Read Only:** Migrations of data at rest, key wrapping, or session tokens must follow an explicit expand-and-contract lifecycle (`dual-read / write-new -> background re-encrypt -> verify 100% decryption -> disable legacy read -> revoke old keys`). Never destroy or overwrite a Key Encryption Key (KEK) or Data Encryption Key (DEK) before verifying decryptability and rollback.
4. **Zero Secret Leakage:** Never commit private keys, 256-bit preshared keys (PSKs), passwords, or production certificates to version control, CBOM JSON outputs, CI logs, or pull request comments. Never pass database credentials via CLI arguments visible in `ps`.
5. **Verify on the Wire (Confidentiality AND Authentication Separately):** Never report a migration complete based on configuration edits or static scans alone. Verify negotiated TLS versions, PQC hybrid KEX groups, cipher suites, authentication mechanisms, and channel binding against the actual application handshake. Note that negotiating PQC KEX (confidentiality) never certifies protection against active MITM if authentication still relies on a compromised classical key.
6. **Human Approval for Destructive Actions:** Switching to Mode B kill-switches, invalidating active production sessions, rotating live database credentials, or removing classical TLS fallbacks on public endpoints requires explicit operator approval.

---

## 1. Threat Model, December 2026 Context & Cryptographic Triage

### 1.1 Current Situation (December 2026)

This specification reflects primary advisories and research published through December 3, 2026:

* **Frontier AI Structured-Lattice Research (November 30, 2026):** Anthropic published four machine-checked (Lean 4) mathematical papers introducing a theoretical quantum quasi-polynomial-time algorithm targeting structured lattice problems (Ring- and Module-LWE/SIS) underlying `ML-KEM` and `ML-DSA`. Both Anthropic and the **Cryptography Incident Review Group (CIRG)** confirmed the attack carries "galactic" computational costs with **no immediate practical threat** to deployed `ML-KEM`/`ML-DSA` parameters, while lowering long-term confidence in structured lattices and reinforcing the need for higher parameter sets and cross-family crypto-agility.
* **Coordinated Government Advisories (December 2, 2026):** The U.S. **ONCD, NSA, and CISA** issued a joint statement confirming frontier AI disclosures affecting cryptographic security assumptions while stating there is **no confirmed immediate, widespread threat** to active encryption. On the same day, **NSA issued Advisory PP-26-4956** (*Immediate Actions to Push Toward Post-Quantum*) and the **UK NCSC** issued urgent migration guidance emphasizing immediate inventory (including non-CNSA curves, 256-bit curves, EdDSA, and hardware/firmware roots of trust), TLS 1.3 PQC hybrid KEX, and accelerated transition to CNSA 2.0.
* **Code-Based PQC Caution (September/October 2026):** Germany's **BSI** published a standalone statement (September 29 / October 1, 2026, ahead of the early-2027 revision of TR-02102-1) advising that **`Classic McEliece`** (a code-based scheme, not lattice-based) is **no longer suitable for new developments** following structural cryptanalysis papers, while noting no practical attack exists against deployed parameters and existing hybrids retain their classical security baseline.

### 1.2 Regulatory & Transition Timelines

| Framework | Key Milestones |
| :--- | :--- |
| **NSA CNSA 2.0** (National Security Systems) | **Jan 1, 2027:** Required for all new acquisitions. **2030:** Networking equipment, VPNs, and software/firmware signing must be exclusively CNSA 2.0. **2033:** OS, browsers, cloud, and custom applications. **2035:** Complete purge of legacy fallbacks. |
| **NIST IR 8547** (Finalized Oct 2026) | **After Dec 31, 2030:** Quantum-vulnerable public-key algorithms (RSA, ECC, DH) **deprecated** (prohibited in new architectures; federal HVAs face 2030 KEX / 2031 signature deadlines). **After Dec 31, 2035:** **Disallowed**. |

### 1.3 Threat Vectors

1. **Harvest Now, Decrypt Later (HNDL):** Adversaries passively record TLS traffic, VPN tunnels, database replication streams, and encrypted backups today to decrypt them once classical asymmetric primitives fail.
2. **Active Man-in-the-Middle (MITM) & Forgery:** If RSA or 256-bit ECC (`P-256`, `X25519`, `Ed25519`, `secp256k1`) is actively broken by quantum or classical/AI-assisted cryptanalysis, adversaries can forge CA certificates, SSO/OIDC/SAML tokens, passkeys, package signatures, and SSH identities in real time. Because signatures protect active identity, urgent signature inventory cannot wait for "Q-Day".
3. **Cross-Family Algorithmic Risk:** Rapid cryptanalytic progress can erode any mathematical family, as shown by structural code-based progress against `Classic McEliece` (2026 BSI statement) and theoretical structured-lattice progress (Anthropic, November 2026). Architectures must maintain **crypto-agility** and **hybridization** across distinct mathematical families.

### 1.4 Primitive Survival Matrix

| Primitive Category | Algorithms | Status | Agent Action |
| :--- | :--- | :--- | :--- |
| **Symmetric AEAD (256-bit)** | `AES-256-GCM`, `AES-256-GCM-SIV`, `XChaCha20-Poly1305`, `ChaCha20-Poly1305` | **SAFE** (Grover reduces 256-bit brute-force margin to ~128-bit quantum security) | **RETAIN.** Enforce nonce hygiene, AAD header/context binding, key commitment, and safe key wrapping. |
| **Lightweight Symmetric (128-bit)** | `AES-128-GCM`, `Ascon-AEAD128` (NIST SP 800-232) | **CONSTRAINED / LEGACY** (below 256-bit CNSA 2.0 quantum-safety target) | **UPGRADE TO 256-BIT** on servers, databases, and backups. Retain 128-bit AEAD only on constrained embedded/IoT devices. |
| **Cryptographic Hashes & MACs** | `BLAKE3`, `SHA-384`, `SHA-512`, `SHA3-384`, `SHA3-512`, `HMAC-SHA384` | **SAFE** | **RETAIN / EXPAND.** Use for KDFs, single-domain internal MACs, key commitment, and supply-chain digest pinning. |
| **Classical Asymmetric (256-bit / Legacy)** | `RSA-2048`, `P-256`, `X25519`, `Ed25519`, `secp256k1`, `BLS12-381`, `DSA`, `DH-2048` | **HIGH PRIORITY INVENTORY / MIGRATE** | **FLAG & MIGRATE.** Never use standalone for key exchange, wrapping, or long-term trust. In hybrids (`X25519MLKEM768`), note that if 256-bit curves weaken, security rests on the PQC half alone. |
| **Classical Asymmetric (Transitional)** | `P-384`, `P-521`, `RSA-3072+` (CNSA transitional); `X448`, `Ed448`, `Brainpool` (non-CNSA) | **HYBRID-ONLY** | **USE IN HYBRIDS ONLY** paired with `ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA`, or 256-bit PSKs. Prefer `P-384` (or `RSA-3072+`) for transitional roots where interoperability requires them. |
| **Post-Quantum KEMs (Structured Lattice)** | `ML-KEM-768`, `ML-KEM-1024` (FIPS 203) | **REQUIRED (HYBRID)** | **DEPLOY IN HYBRIDS.** Prefer `ML-KEM-1024` (`SecP384r1MLKEM1024`) wherever both endpoints support it; use `X25519MLKEM768` where ecosystem interoperability requires it. |
| **Post-Quantum KEMs (Alternative Families)** | `FrodoKEM-1344-SHAKE` (unstructured LWE), `HQC` (code-based, NIST IR 8545, standard in progress) | **DIVERSIFICATION / HYBRID** | **PLAN FOR AGILITY.** Use `FrodoKEM-1344-SHAKE` only over TCP control-plane/key-wrapping channels (~43 KB handshake). Adopt `HQC` once its FIPS standard is published. |
| **Post-Quantum Signatures** | `SLH-DSA` (FIPS 205, stateless hash-based), `ML-DSA-87` (FIPS 204), `XMSS`/`LMS` (stateful hash-based) | **REQUIRED (HYBRID `AND`)** | **DEPLOY.** Prefer `SLH-DSA` (zero lattice assumptions) for roots, firmware, and immutable logs; use `ML-DSA-87` + `P-384` with strict `AND` verification for general signing. |
| **Avoid for New Deployments** | `MD5`, `SHA-1` (certs/sigs), `3DES`, `RC4`, `TLS <= 1.2`, `Classic McEliece` (new projects) | **AVOID / REMOVE** | **REMOVE OR REPLACE.** See Section 6.1 for the Sep/Oct 2026 BSI Classic McEliece statement. |

---

## 2. Automated Cryptographic Inventory (CBOM)

Before modifying any code or database configuration, the agent **MUST** generate a Cryptographic Bill of Materials (CBOM) covering the repository and infrastructure state.

### 2.1 Mandatory Scan Targets

* **Dependency Lockfiles & Manifests:** `Cargo.toml`, `Cargo.lock`, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `pyproject.toml`, `requirements.txt`, `go.mod`, `go.sum`. Flag both classical crypto packages (`rsa`, `p256`, `k256`, `ed25519-dalek`, `x25519-dalek`, `jsonwebtoken`, `jose`, `node-forge`, `tweetnacl`, `elliptic`, `secp256k1`, `@noble/curves`, `@noble/ed25519`, `cryptography`, `pycryptodome`, `openssl`) and **Rust TLS provider traps** (`tls-rustls-ring`, `ring`, `native-tls`).
* **Source-Level Cryptographic Imports & Call Sites:** Direct imports such as `ed25519_dalek`, `x25519_dalek`, `rsa::Oaep`, `rsa::Pkcs1v15`, `p256::`, `k256::`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, and curve/signature identifiers (`secp256k1`, `ES256K`, `BLS12-381`).
* **Infrastructure as Code (IaC), SSH & Proxies:** Terraform (`.tf`, including `tls_private_key` and `ecdsa_curve = "P256"`), Pulumi, CloudFormation, Kubernetes manifests (`Ingress`, `Secret`, `Certificate`, `Issuer`), Dockerfiles, Nginx/Envoy/Caddy/HAProxy (`ssl_ecdh_curve`), PostgreSQL/MySQL configs (`ssl_groups`, `ssl_min_protocol_version`), and SSH configs/keys (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-dss`, `ssh-rsa`).
* **Connection Strings & Env Vars:** Database connection URIs (PostgreSQL, MySQL, Redis, MongoDB), `sslmode`, `channel_binding`, `tls`, KMS key ARNs, JWT signing algorithms/JWKS URLs.
* **Certificates, Keys & Backup Scripts:** `.pem`, `.crt`, `.cer`, `.key`, `.pub`, `.p12`, `.pfx`, `.jks` files, PEM private-key headers, and backup scripts invoking `gpg`, `pg_dump`, `wal-g`, or `age`.
* **External Control Planes (Manual / API Inventory):** Cloud KMS/HSM key types, IdP/SSO signing certificates (OIDC/SAML), CDN/edge TLS policies, container registries, and hardware/firmware roots of trust (TPM, Secure Boot, BMC).

### 2.2 Machine-Validated CBOM Output Schema

Agents must emit findings validated against [`schemas/cbom.schema.json`](schemas/cbom.schema.json) (v1.1.0), which requires explicit `audit_status` (`PASS`, `FAIL`, `UNKNOWN`) and `coverage` counters so skipped files never masquerade as a clean audit (see [`examples/cbom-sample.json`](examples/cbom-sample.json)).

Generate an initial static CBOM locally with zero external dependencies using [`tools/cbom_scan.py`](tools/cbom_scan.py). Static `PASS` means only that no heuristic signatures matched across scanned files; it **never** certifies live wire negotiation, cloud KMS configuration, or runtime library behavior.

---

## 3. Database Security & Cryptographic Hardening (Core Directive)

Databases are the highest-value target for both HNDL and active compromise. Agents auditing or refactoring database infrastructure **MUST** verify and enforce all five layers below without introducing self-contradictory configurations.

### 3.1 Database Transport Layer (Wire Security)

* **Problem:** Standard database drivers (`sqlx`, `pg`, `psycopg`, `mysql2`, `jdbc`) frequently allow TLS 1.2, negotiate classical-only TLS 1.3 (`X25519`/`P-256`), default to unverified `sslmode` settings (`prefer` or `require`, which encrypts without verifying CA or hostname and allows active MITM), or pull a TLS provider without PQC support.
* **Agent Directives:**
  1. **Enforce TLS 1.3 Minimum & `sslmode=verify-full`:** Disable TLS 1.2 and below (`ssl_min_protocol_version = 'TLSv1.3'` in PostgreSQL). Require `sslmode=verify-full` everywhere unless traffic stays strictly on a local Unix domain socket or an audited PSK-authenticated tunnel.
  2. **Require RFC 10024 PQC-Hybrid KEX (with Ecosystem Awareness):**
     * **PostgreSQL 18+ with OpenSSL 3.5+:** Configure `ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768'` (putting `SecP384r1MLKEM1024` first on owned internal links; if a temporary classical fallback is unavoidable during rollout, permit only `secp384r1`).
     * **Rust (`rustls` + `sqlx`/`reqwest`/`tonic`):** Watch for the **`ring` provider trap**. Crates such as `sqlx` often default to `tls-rustls-ring`, and **`ring` does NOT support RFC 10024 PQC hybrid KEX**. Switch explicitly to `aws-lc-rs` (for example, `tls-rustls-aws-lc-rs` with `rustls >= 0.23.27`). Note that **`rustls 0.23` exposes `X25519MLKEM768` only** (not `SecP384r1MLKEM1024`); if 256-bit curves weaken, `X25519MLKEM768` relies on `ML-KEM-768` alone. Where policy mandates `SecP384r1MLKEM1024`, terminate TLS through OpenSSL 3.5+ or encapsulate traffic inside a PSK-hardened tunnel.
     * **Wire Verification Warning (`pg_stat_ssl`):** PostgreSQL's `pg_stat_ssl` view reports TLS version and cipher suite, **not** the negotiated KEX group. Confirming `TLSv1.3` in `pg_stat_ssl` does **not** prove `ML-KEM` was negotiated. Verify the actual application driver handshake (client TLS telemetry or packet capture) in addition to `openssl s_client -starttls postgres -connect <host>:5432 -groups SecP384r1MLKEM1024 -brief`.
  3. **Tunnel Encapsulation (Mandatory if DB Engine or Driver Lacks Native PQC, or in Mode B):** If a managed database (RDS, Cloud SQL, Neon, Supabase) or driver lacks native PQC-hybrid TLS 1.3, **DO NOT** expose the database over public networks or rely solely on classical TLS. Encapsulate all DB traffic inside a private tunnel:
     * **WireGuard with 256-bit `PresharedKey`:** Protects against HNDL and active MITM while the PSK remains secret, **but a static PSK does not provide post-quantum forward secrecy if later compromised**. Rotate PSKs on an automated schedule or use a PQ-PSK rotation daemon whose KEM suite avoids `Classic McEliece` for new deployments.
     * **IPsec IKEv2 with PPK (RFC 8784)** or **`stunnel`** configured with external TLS 1.3 `PSKsecrets` (and `options = NO_TICKET` to prevent session-ticket binder conflicts). Do **not** assume Envoy supports external TLS 1.3 PSKs (Envoy tracks TLS-PSK as unsupported under issue `#13237`).
  4. **Eliminate Public CA Dependency for Internal DBs:** Pin a dedicated internal CA for `sslmode=verify-full` rather than trusting public WebPKI roots. For PostgreSQL TLS server certificates, see the non-contradictory rule in Section 3.3 below.

### 3.2 Data at Rest & Envelope Encryption (Crypto-Agility & Key Commitment)

* **Problem:** Database payloads encrypted with `AES-256-GCM` or `XChaCha20-Poly1305` remain vulnerable if (a) DEKs are wrapped with classical `RSA-OAEP` or standalone `ECIES`, (b) ciphertext headers and record context are not bound as AAD, (c) random 96-bit nonces exceed NIST SP 800-38D birthday limits ($2^{32}$ messages per key in `AES-256-GCM`), or (d) multi-key ciphertext ambiguity is exploited because neither `AES-256-GCM` nor `XChaCha20-Poly1305` is natively key-committing.
* **Agent Directives:**
  1. **Audit Key Wrapping:** Replace `RSA-OAEP` and classical ECC key wrapping in KMS, secret managers, and application envelopes with **pure symmetric wrapping** (`AES-256-KW`, `AES-256-GCM-SIV`, or `XChaCha20-Poly1305`) or **hybrid `ML-KEM` / `FrodoKEM`**.
  2. **Enforce Self-Describing Headers Bound via AAD + Concrete Key Commitment:** Every encrypted database column or blob must store an explicit header conforming to [`schemas/envelope-header.schema.json`](schemas/envelope-header.schema.json):
     ```json
     {
       "v": 2,
       "alg": "XCHACHA20_POLY1305",
       "kdf": "BLAKE3",
       "kek_id": "kek-2026-12-sym-01",
       "salt": "<base64-32-bytes>",
       "key_commitment": "<base64-32-bytes>",
       "aad_context": "tenant:01J...|table:secrets|col:payload|row:01J...",
       "nonce": "<base64-24-bytes>",
       "ciphertext": "<base64-ciphertext-plus-tag>"
     }
     ```
     * **Mandatory AAD Binding:** Serialize the immutable header fields (`v`, `alg`, `kdf`, `kek_id`, `salt`) **together with** `aad_context` (`tenant_id`, `table`, `column`, `record_id`) into the AEAD AAD to block algorithm-downgrade and cross-row/cross-tenant ciphertext swapping.
     * **Per-Record Subkeys & Key Commitment (Scoped by Workload):**
       * **Single-tenant tables using `XChaCha20-Poly1305`:** The 192-bit random nonce avoids practical birthday collisions; AAD-bound headers + context are sufficient without extra custom KDF glue.
       * **High-volume `AES-256-GCM` tables or multi-tenant secret stores:** Generate a fresh 256-bit random `salt` per record and derive two domain-separated outputs via `BLAKE3` (`derive_key`) or `HKDF-SHA384` (never invent ad-hoc schemes):
         1. `record_key = KDF(DEK, "pqc-env-v2:enc" || salt || aad_context)` (eliminates the $2^{32}$ nonce limit for `AES-256-GCM` and isolates every record).
         2. `key_commitment = KDF(DEK, "pqc-env-v2:commit" || salt || canonical_header || aad_context)` (32 bytes, verified in constant time **before** AEAD decryption; alternatively use the audited **CTX** key-committing AEAD construction).
     * **Cipher Choice:** Prefer `XChaCha20-Poly1305` (192-bit nonce) or `AES-256-GCM-SIV` for new schemas.
  3. **Application-Layer E2E Encryption:** Treat cloud volume encryption (EBS, GCP Persistent Disk, Azure Managed Disks) as baseline compliance, not a boundary against hypervisor, snapshot-API, or cloud KMS compromise. Encrypt sensitive PII, credentials, and user secret stores at the application layer.

### 3.3 Database Authentication & Credential Hygiene (Non-Contradictory PostgreSQL Rule)

* **Problem:** Classical mTLS client certificates (`RSA`/`P-256`) and external OIDC/IAM tokens (`RS256`) can be forged under active asymmetric compromise. Conversely, `SCRAM-SHA-256` without channel binding can be relayed by an active MITM, while putting a pure `ML-DSA` server certificate onto PostgreSQL breaks RFC 5929 `tls-server-end-point` channel binding (`could not find digest for NID UNDEF`).
* **Agent Directives (Non-Contradictory Specification):**
  1. **PostgreSQL TLS Certificate + Channel Binding Pairing:** Keep the PostgreSQL server certificate on **ECDSA P-384 (SHA-384)** (which maps cleanly to SHA-384 under RFC 5929) paired with `ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768'` and client-enforced **`channel_binding=require`** (`scram-sha-256-plus`) + **`require_auth=scram-sha-256`** with automatically rotated 256-bit machine-generated passwords.
  2. **Do NOT Contradict Channel Binding with Pure `ML-DSA` Server Certs:** Do not instruct PostgreSQL to use a pure `ML-DSA` server certificate while enforcing `channel_binding=require` until both server and client drivers support RFC 5929 digest mapping for PQC OIDs. In **Mode B** (assumed ECC compromise), protect database identity by encapsulating PostgreSQL inside a **256-bit PSK-authenticated outer tunnel** (WireGuard PSK or IPsec PPK), keeping `SCRAM-SHA-256` inside the tunnel.
  3. **Post-Hardening Rotation Gate:** Flag any database password, replication secret, or static API key that traversed classical-only TLS for rotation **strictly after** wire verification confirms PQC/PSK transport is active.

### 3.4 Backups, WAL Logs, Replication, and Audit Trails

* **Problem:** Encrypted backups (`pg_dump`, WAL-G, object-store snapshots) often use classical `GPG` (RSA) or legacy `age` (`X25519`-only). Read-replica and CDC streams frequently bypass application TLS policies.
* **Agent Directives:**
  1. **Mode-Appropriate Backup Encryption:**
     * **Mode A / Mode A+:** Replace classical RSA/GPG and legacy X25519 `age` (`< v1.3`) with **`age` v1.4+ post-quantum hybrid recipients (`mlkem768x25519`, `age1pq1...`)** or symmetric 256-bit AEAD. Never pass database credentials in CLI arguments (use `PGPASSFILE` / `libpq` env vars) and always write atomically via a staging file with `trap` cleanup (see [`examples/age-pq-backup.sh`](examples/age-pq-backup.sh)).
     * **Mode B / Zero-Lattice at Rest:** Because backups at rest do not require public-key cryptography, prefer **pure symmetric 256-bit AEAD** (`XChaCha20-Poly1305` or `AES-256-GCM`) with an offline or HSM-held KEK, eliminating both classical ECC and lattice assumptions on archived data.
  2. **Replication & CDC Streams:** Enforce the exact same PQC-hybrid TLS 1.3 or PSK-tunnel rules on WAL streaming, logical replication, and CDC pipelines as on application queries.
  3. **Immutable Audit Logs:** Migrate compliance audit-log signing from standalone RSA/ECDSA to stateless hash-based signatures (`SLH-DSA`, FIPS 205) or externally anchored keyed `BLAKE3` hash chains.

---

## 4. Mode A: Proactive Readiness (Standard Baseline)

*Execute this baseline across all repositories to neutralize HNDL and establish crypto-agility. Checklist: [`checklists/mode-a-proactive.md`](checklists/mode-a-proactive.md).*

* **CBOM Dependency & Source Audit:** Scan lockfiles, source imports, IaC definitions, and crypto configs using `tools/cbom_scan.py` and flag every classical asymmetric call site, `tls-rustls-ring` provider, and non-CNSA/256-bit curve.
* **TLS 1.3 Hybrid KEX (RFC 10024):** Disable TLS 1.2 and below. Enable `SecP384r1MLKEM1024` first on owned internal links (with `X25519MLKEM768` where clients such as `rustls 0.23` require it) and `X25519MLKEM768` on public browser edges.
* **Crypto-Agility Abstraction:** Isolate all cryptographic primitives behind swappable interfaces and enforce versioned, AAD-bound, key-committing envelopes ([`schemas/envelope-header.schema.json`](schemas/envelope-header.schema.json)).
* **Token Architecture (Respecting Trust Boundaries):**
  * **Single trust domain (point-to-point / tightly bounded internal services):** Symmetric MACs (`PASETO v4.local`, keyed `BLAKE3`, or `HMAC-SHA384`) with short TTLs and automated rotation are fast and quantum-safe. **Warning:** Every verifier holding the symmetric key can also forge tokens. Never share a symmetric signing key across untrusted or multi-tenant verifiers.
  * **Multi-verifier / cross-boundary / federated tokens (OIDC, public APIs):** Keep asymmetric verification separation and migrate to **hybrid PQC signatures** (`P-384` + `ML-DSA-87` or `SLH-DSA`, verifying both via `AND`). When migrating legacy JWTs, never reuse the same verifier or key material across asymmetric and symmetric algorithms and explicitly reject `alg: none`.
* **Phishing-Resistant User Auth:** Retain WebAuthn/Passkeys in Mode A and Mode A+ (password + TOTP is vulnerable to phishing). Track FIDO/WebAuthn PQC signature updates from your IdP rather than downgrading users to phishable credentials prematurely.
* **OpenSSH Hardening:** Upgrade OpenSSH to `10.0+` enforcing `mlkem768x25519-sha256` KEX. For hybrid host/user keys, upgrade to **OpenSSH `10.6+`** (October 2026), which ships **`ssh-mldsa44-ed25519`** (regenerate any incompatible experimental `10.4`/`10.5` `@openssh.com` keys). Always verify `ssh -Q key` on both endpoints and run `sshd -t` before modifying `HostKeyAlgorithms` or `PubkeyAcceptedAlgorithms`.
* **PQC Signature Readiness (`AND` Verification):** Deploy `ML-DSA-87` (FIPS 204) and stateless `SLH-DSA` (FIPS 205) dual-signing pipelines for internal CAs, release artifacts, and immutable audit logs. Hybrid signature verification **MUST** enforce **`AND`** semantics (both signatures valid; reject `OR` and protect against signature stripping or policy downgrade).
* **Edge & Telemetry Enforcement:** Enable PQC TLS policies on all CDNs and load balancers, and alert on handshakes falling back to classical-only RSA or ECC.

---

## 4.5 Mode A+: Elevated Cryptographic Threat (Recommended Current Posture — Dec 2026)

*Execute Mode A+ whenever credible government advisories or frontier AI cryptanalysis disclosures emerge without a confirmed practical break (the active global posture as of December 2–3, 2026 per ONCD/NSA/CISA, NSA PP-26-4956, UK NCSC, and CIRG). Mode A+ prepares everything required for instant Mode B failover **without** disrupting production authentication or triggering destructive kill-switches prematurely. Checklist: [`checklists/mode-a-plus-elevated.md`](checklists/mode-a-plus-elevated.md).*

* **Urgent 256-Bit Signature & Curve Inventory:** Prioritize immediate inventory of all 256-bit curves and classical signatures highlighted under NSA PP-26-4956 and December 2026 guidance: `P-256`, `X25519`, `Ed25519`, `secp256k1`, `BLS12-381`, `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ES256`/`ES256K`/`EdDSA` tokens, and `P-256` CA/leaf certificates.
* **Select Highest Practical Parameter Sets (CIRG Alignment):** Where both endpoints are controlled, prefer `SecP384r1MLKEM1024` over `X25519MLKEM768` (leaving only `P-384` as temporary classical fallback) and prefer `ML-DSA-87` / `SLH-DSA-SHAKE-256s` + `P-384` over `ML-DSA-44` / `Ed25519` where supported.
* **Pre-Stage Independent Emergency Root of Trust & PSKs:** You cannot safely distribute emergency PSKs or artifact hashes over a compromised network after a break occurs. In Mode A+, pre-stage:
  1. Per-service 256-bit emergency PSKs generated offline and stored in isolated hardware/offline break-glass media (never shared across unrelated services).
  2. Independent operator out-of-band verification channels and break-glass administrative procedures.
  3. Verified `SHA-256`/`SHA-384`/`BLAKE3` digests of trusted build toolchains, base container images, and vendored dependency mirrors fetched while roots of trust remain intact.
* **Third-Party & Hardware Vendor Readiness Audit:** Audit and document PQC/CNSA 2.0 readiness and failover plans for every critical external dependency: cloud KMS/HSM key-wrapping options, IdP/SSO providers, CDN/WAF edges, managed databases, and hardware/firmware roots of trust (TPM, Secure Boot, UEFI/BMC signing).
* **Dry-Run Mode B Failover:** Test WireGuard PSK / IPsec PPK tunnel cutover, `dual-read` envelope re-encryption, and offline backup restores in staging so Mode B execution is verified and fast if triggered.

---

## 5. Mode B: Targeted Active Compromise (Emergency Protocol)

*Execute Mode B **only** upon confirmed practical cryptanalysis against a specific cryptographic family, and **only with explicit operator approval** for destructive cutovers. Checklist: [`checklists/mode-b-active-compromise.md`](checklists/mode-b-active-compromise.md).*

### 5.1 Targeted Compromise Response Matrix

Do not assume every cryptographic family breaks simultaneously. Scope emergency actions to the actually compromised family:

| Compromised Family | Mandatory Immediate Pivot | What Stays Safe |
| :--- | :--- | :--- |
| **RSA Compromise** | Purge RSA certs, `RSA-OAEP` wrapping, `RS256`/`PS256` tokens, and `ssh-rsa`. Move transitional roots to `P-384` + PQC (`ML-DSA-87` / `SLH-DSA`). | 256-bit AEAD, strong hashes, `P-384` (if ECC intact), `ML-KEM`, `ML-DSA`, `SLH-DSA`. |
| **256-Bit ECC or General Classical ECC Compromise** | Treat classical TLS auth, public WebPKI ECC CAs, `ES256`/`EdDSA` OIDC, classical SSH keys, and classical WebAuthn as compromised for active MITM. Activate pre-staged **256-bit PSK tunnels** (WireGuard PSK / IPsec RFC 8784 PPK / `stunnel` external PSK) to restore authentication, not just KEX. | 256-bit AEAD, strong hashes, pre-staged PSKs, `SLH-DSA`, `ML-KEM`/`ML-DSA` (if lattices intact), `FrodoKEM`. |
| **Module-Lattice Compromise (`ML-KEM` / `ML-DSA`)** | Disable standalone/sole reliance on `ML-KEM` and `ML-DSA`. Retain classical `P-384` hybrid baseline (if ECC intact), activate **256-bit PSK tunnels**, pivot long-term signatures to pure hash-based **`SLH-DSA` (FIPS 205)** / `XMSS` / `LMS`, and transition KEMs to **`FrodoKEM-1344-SHAKE`** (TCP/control-plane) or **`HQC`** (code-based, once standardized). | 256-bit AEAD, strong hashes, `SLH-DSA`/`XMSS`/`LMS`, `HQC`, pre-staged PSKs, classical `P-384` (if ECC intact). |
| **Symmetric Primitive Compromise** | Rotate AEAD/MAC/KDF suite via crypto-agile envelope headers (`v` bump, `dual-read` -> re-encrypt -> revoke legacy KEK). | Unrelated symmetric family (for example, `AES-256` <-> `XChaCha20-Poly1305`, `SHA-384` <-> `BLAKE3` / `SHA3-512`). |
| **Root-of-Trust / CA Compromise** | Revoke compromised root, switch to pre-staged offline emergency root (`SLH-DSA` / `XMSS` / pre-staged PSKs), freeze supply chain to pre-verified digest mirrors. | Offline pre-staged roots and locally controlled symmetric keys. |

### 5.2 Core Mode B Directives (Strict Execution Order)

1. **Separate Confidentiality from Authentication:** Negotiating `X25519MLKEM768` protects confidentiality only; if RSA/ECC is broken, an active attacker can still forge the server certificate and MITM the handshake. Every internal link in Mode B MUST authenticate via **pre-staged out-of-band 256-bit PSKs** (WireGuard `PresharedKey`, IPsec IKEv2 PPK RFC 8784, or `stunnel` external PSK with `options = NO_TICKET`) or uncompromised PQC signatures (`SLH-DSA` / `ML-DSA-87` with `AND` policy). Note that TLS 1.3 `psk_dhe_ke` with classical DHE does not provide PQ forward secrecy if both the PSK leaks and DHE breaks; rotate PSKs aggressively or pair with uncompromised PQ-KEX.
2. **Hard Blocking Gate Before Secret Rotation:** **NEVER** rotate database passwords, replication secrets, CDC tokens, or KEKs until wire verification confirms the Mode B PSK/PQC transport channel is active. Rotating credentials over a still-compromised classical channel immediately burns the new secrets.
3. **Emergency Break-Glass Auth (Explicit Phishing Trade-Off):** If classical OIDC/SSO, SSH pubkeys, and WebAuthn/Passkeys are compromised, switch privileged operator access to `Argon2id` credentials paired with symmetric `HMAC`/`TOTP` **strictly inside pre-staged PSK-bound VPN/admin channels** (because password + TOTP is phishing-vulnerable on open networks).
4. **Pure Symmetric Backups & Application-Layer E2E Encryption:** Encrypt backups and sensitive payloads with `XChaCha20-Poly1305` or `AES-256-GCM` (AAD-bound, key-committing) under offline/HSM-held symmetric keys, treating public DNS, BGP, and compromised cloud hardware roots as untrusted.
5. **Hash-Pinned Supply Chain Freeze:** Lock registries, toolchains, and container images (`@sha256:...`) to offline vendored mirrors verified strictly against **pre-staged** `SHA-256`/`SHA-384`/`BLAKE3` digests (hashes fetched from an untrusted network after compromise prove nothing about provenance).
6. **Classical Fallback Kill-Switch & Token Purge:** After transport and break-glass auth are verified, hard-drop classical-only handshakes, invalidate compromised asymmetric session tokens, and disable untrusted external JWKS validators.

---

## 6. Independent & Non-NSA Cryptographic Alternatives

For architectures avoiding NSA-designed or NSA-influenced parameters (`SHA-2`, NIST `P-256`/`P-384`), map CNSA 2.0 / NIST primitives to independent academic and European (BSI/ANSSI) options while keeping mathematical families distinct.

| Function | CNSA 2.0 / NIST Standard | Independent / Non-NSA Alternative | Engineering Guidance for Agents |
| :--- | :--- | :--- | :--- |
| **Symmetric AEAD (256-bit)** | `AES-256-GCM` | **`XChaCha20-Poly1305`** (block-cipher alt: `Serpent-256` with Encrypt-then-MAC `BLAKE3`) | Constant-time in pure software with a 192-bit nonce. `Serpent-256` requires an authenticated mode (not an AEAD standalone); `Ascon-AEAD128` (SP 800-232) is 128-bit IoT only. |
| **Hash / MAC / KDF** | `SHA-384`, `SHA-512` | **`BLAKE3`** (alt: `BLAKE2b-512`, `SHA3-384/512`, `TurboSHAKE256`) | Length-extension immune; native keyed-MAC and KDF modes with domain separation; set explicit 32- or 64-byte output length per target margin. |
| **PQC Key Exchange (KEM)** | `ML-KEM-1024` (FIPS 203, module lattice) | **`FrodoKEM-1344-SHAKE`** (unstructured LWE, BSI/ANSSI) or **`HQC`** (code-based, NIST IR 8545) | `FrodoKEM-1344-SHAKE` drops algebraic ring/module structure (`21,520 B` PK + `21,696 B` CT, ~43 KB round-trip) — deploy on **TCP control-plane, key wrapping, or PQ-PSK rotation only** (not raw UDP/QUIC). Adopt `HQC` for true code-based diversity once its FIPS standard publishes. |
| **PQC Signatures (General)** | `ML-DSA-87` (FIPS 204, module lattice) | **`SLH-DSA-SHAKE-256s` / `256f`** (FIPS 205 / SPHINCS+, hash-based) | Stateless, relies solely on hash security (zero lattice assumptions). Use `-256s` (~29.8 KB sig) for roots/releases and `-256f` (~49.8 KB sig) for high-frequency signing. *(Note: `FN-DSA` / FIPS 206 is not yet finalized and is a structured NTRU lattice.)* |
| **PQC Signatures (Root / FW)** | `LMS`, `XMSS` | **`SLH-DSA-SHAKE-256s`** or **`XMSS`** (RFC 8391) | Prefer stateless `SLH-DSA` to eliminate `XMSS`/`LMS` state-reuse failures across VM snapshots and distributed HSMs. |
| **Classical ECC (Hybrids)** | `P-384` (CNSA transitional) | **`X448` / `Ed448`** (alt: `BrainpoolP384r1` / `P512r1`) | Transparently generated parameters (~224-bit classical security); non-CNSA. Keep `P-384` or `RSA-3072+` for interoperable transitional roots until pure PQC/hash roots replace them. |

### 6.1 Engineering Rules for Algorithm Diversity

1. **Avoid `Classic McEliece` in New Systems (BSI Sep 29 / Oct 1, 2026):** Germany's BSI advised in a standalone statement (ahead of the early-2027 TR-02102-1 revision) that `Classic McEliece` is no longer suitable for new developments due to structural code cryptanalysis. Existing hybrids retain their classical baseline, and no practical break exists; for greenfield systems, use `ML-KEM`, `FrodoKEM`, or `HQC` (once standardized).
2. **Combine Distinct Mathematical Families:** `ML-KEM`, `ML-DSA`, `FN-DSA`, and `sntrup761` are all structured lattices; `FrodoKEM` removes algebraic structure (unstructured LWE) within the lattice family. For true cross-family independence, pair **hash-based** (`SLH-DSA`), **code-based** (`HQC` once standardized), **256-bit symmetric** (`PSK` / `XChaCha20-Poly1305` / `AES-256`), and transitional classical (`P-384` / `X448`).
3. **Use Vetted KEM Combiners:** Always combine hybrid shared secrets together with public keys, ciphertexts, and domain separators in an audited KDF (`BLAKE3` / `SHAKE256` / `HKDF-SHA384`, per RFC 9954 / RFC 10024), never raw XOR.

---

## 7. Practical "Zero-NSA" Stack & Target Architecture

### 7.1 Production Stack (Deployable Today)

* **Data at Rest, DB Envelopes & Backups:** `XChaCha20-Poly1305` + `BLAKE3` KDF/MACs, AAD-bound versioned headers (with per-record `salt` + `key_commitment` on multi-tenant stores), and offline/HSM symmetric KEKs.
* **Internal Transport & DB Tunnels:** WireGuard with automatically rotated 256-bit `PresharedKey` wrapping TLS 1.3 (`SecP384r1MLKEM1024` or `X25519MLKEM768`).
* **Single-Domain Service Tokens:** Keyed `BLAKE3` MACs or `PASETO v4.local` with short-TTL key rotation (kept strictly inside one trust domain).
* **Long-Term Signatures (Internal Root CA, Artifacts, Audit Logs):** `AND`-verified dual signatures pairing `P-384` (or `Ed448` in non-NIST internal PKIs) with `SLH-DSA-SHAKE-256s`.
* **Public Edge (Browser TLS 1.3):** Pair `X25519MLKEM768` (RFC 10024) with `TLS_CHACHA20_POLY1305_SHA256` to avoid AES/AES-NI side channels (accepting `SHA-256` per RFC 8446 cipher-suite limits), or `TLS_AES_256_GCM_SHA384` for 384-bit hash margin.

### 7.2 Target Control-Plane Profile (Audited Libraries Required)

* **TCP Control-Plane / PQ-PSK Rotation:** 3-way hybrid `P-384 (or X448) + FrodoKEM-1344-SHAKE + 256-bit PSK` via a vetted `BLAKE3` KEM combiner over **TCP only** (~43 KB handshake). Adopt once backed by an audited protocol library; deploy Section 7.1 in the meantime.

---

## 8. Reference General-Purpose Hybrid Mix (Interoperability + Hardening)

*Use this pragmatic mix for production SaaS, enterprise integrations, and public-facing APIs that require ecosystem compatibility alongside immediate PQC resilience.*

* **Public Edge / CDN / API Gateway:** TLS 1.3 only, enforcing `X25519MLKEM768` (RFC 10024) with `TLS_AES_256_GCM_SHA384` or `TLS_CHACHA20_POLY1305_SHA256`. Emit telemetry on classical-only fallbacks and drop TLS 1.2.
* **Internal Service-to-Service & Database Links:** PostgreSQL 18+ / OpenSSL 3.5+ TLS 1.3 with `SecP384r1MLKEM1024:X25519MLKEM768`, ECDSA `P-384` server cert + `SCRAM-SHA-256` with `channel_binding=require`, encapsulated in WireGuard PSK or IPsec RFC 8784 PPK where drivers lack native PQC or under Mode B.
* **Application-Layer Secret Stores & DB Columns:** `XChaCha20-Poly1305` or `AES-256-GCM` (with per-record derived subkeys / `AES-256-GCM-SIV`) + AAD-bound versioned headers + key commitment + symmetric KMS wrapping.
* **Authentication & Sessions:** Single-domain internal tokens via `HMAC-SHA384` / `PASETO v4.local` / keyed `BLAKE3`; multi-verifier federated tokens via hybrid `P-384 + ML-DSA-87` (`AND` verification); phishing-resistant WebAuthn/Passkeys in Mode A/A+ with `Argon2id + TOTP` reserved strictly for Mode B break-glass over PSK-bound channels.
* **CI/CD, Supply Chain & Release Signing:** Hardcoded `SHA-256`/`BLAKE3` digest pinning (`@sha256:...`) for containers and vendored dependencies + `AND`-verified dual signing (`P-384` paired with `ML-DSA-87` or `SLH-DSA-SHAKE-256s`) for release artifacts.

---

## 9. Standards & Primary References

* **NIST FIPS 203 (Aug 2024):** Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`) — <https://csrc.nist.gov/pubs/fips/203/final>
* **NIST FIPS 204 (Aug 2024):** Module-Lattice-Based Digital Signature Standard (`ML-DSA`) — <https://csrc.nist.gov/pubs/fips/204/final>
* **NIST FIPS 205 (Aug 2024):** Stateless Hash-Based Digital Signature Standard (`SLH-DSA`) — <https://csrc.nist.gov/pubs/fips/205/final>
* **NIST IR 8545 (Mar 2025):** Status Report on the Fourth Round of the NIST PQC Standardization Process (`HQC` selection) — <https://csrc.nist.gov/pubs/ir/8545/final>
* **NIST SP 800-232 (Aug 2025):** Ascon-Based Lightweight Cryptography Standards for Constrained Devices (`Ascon-AEAD128`) — <https://csrc.nist.gov/pubs/sp/800/232/final>
* **NIST IR 8547 (Oct 2026):** Transition to Post-Quantum Cryptography Standards (2030 deprecation / 2035 disallowance) — <https://csrc.nist.gov/pubs/ir/8547/final>
* **IETF RFC 10024 (Aug 2026):** Post-Quantum/Traditional Hybrid Key Agreement for TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) — <https://www.rfc-editor.org/rfc/rfc10024>
* **IETF RFC 5929:** Channel Bindings for TLS (`tls-server-end-point`) — <https://www.rfc-editor.org/rfc/rfc5929>
* **IETF RFC 8784:** Mixing Preshared Keys in IKEv2 for Post-Quantum Security — <https://www.rfc-editor.org/rfc/rfc8784>
* **IETF RFC 8391 / RFC 8554:** `XMSS` and `LMS` stateful hash-based signature schemes — <https://www.rfc-editor.org/rfc/rfc8391>
* **BSI Classic McEliece Statement (Sep 29 / Oct 1, 2026) & TR-02102-1 (early-2027 revision planned):** <https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html>
* **NSA Advisory PP-26-4956 & Press Release (Dec 2, 2026):** *Immediate Actions to Push Toward Post-Quantum* — <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>
* **CIRG Assessment (Nov 30, 2026):** Initial assessment of Anthropic structured-lattice research — <https://cirg.org/>
* **UK NCSC Post-Quantum Cryptography Guidance (Dec 2, 2026):** <https://www.ncsc.gov.uk/>
* **PostgreSQL 18 TLS & `pg_stat_ssl` Documentation:** <https://www.postgresql.org/docs/18/ssl-tcp.html>
* **OpenSSH 10.0+ / 10.6+ Release Notes (`mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`):** <https://www.openssh.com/releasenotes.html>
* **`age` v1.3+ / v1.4+ Post-Quantum Specification (`mlkem768x25519`):** <https://age-encryption.org/>
* **Envoy External TLS-PSK Limitation Tracker (`#13237`):** <https://github.com/envoyproxy/envoy/issues/13237>
