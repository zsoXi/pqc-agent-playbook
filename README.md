# pqc-agent-playbook

An AI-assisted cryptographic incident readiness and post-quantum migration playbook, agent skill, JSON schemas, reference configurations, and CBOM scanner for autonomous coding agents and security engineers.

## Why this exists (December 2026 context)

Between November 30 and December 2, 2026, frontier AI structured-lattice research (Anthropic / [CIRG](https://cirg.org/)), a coordinated ONCD/NSA/CISA statement, [NSA Advisory PP-26-4956](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), and updated UK NCSC guidance shifted post-quantum migration from long-horizon planning to immediate operational readiness. While no practical widespread break of active RSA, ECC, or NIST PQC standards has been confirmed, organizations are urged to inventory all classical asymmetric primitives immediately, prioritize 256-bit curves and signatures, verify hardware/vendor readiness, and prepare fail-closed incident playbooks ahead of the CNSA 2.0 (2027/2030/2033/2035) and NIST IR 8547 (2030/2035) deadlines.

Most compliance guides are high-level PDFs that coding agents cannot execute safely. This repository turns cryptographic hardening into a structured, machine-checkable specification:

- **Machine-Validated CBOM (`schemas/cbom.schema.json` + `tools/cbom_scan.py`):** Zero-dependency static scanner covering classical asymmetric dependencies, Rust `tls-rustls-ring` traps, source-level crypto imports, weak database `sslmode`, NSA PP-26-4956 inventory targets (256-bit curves, SSH key types, IaC PKI), and backup scripts, with explicit `coverage` telemetry and `PASS` / `FAIL` / `UNKNOWN` audit status.
- **Database Cryptographic Hardening:** Non-contradictory 5-layer defense for PostgreSQL 18+ / OpenSSL 3.5+ / `rustls` (`aws-lc-rs`) — pairing ECDSA P-384 server certs with `channel_binding=require` (`scram-sha-256-plus`) and RFC 10024 hybrid KEX (`SecP384r1MLKEM1024:X25519MLKEM768`), key-committing AAD-bound envelope encryption, atomic `age` v1.4+ or pure-symmetric backups, and PSK tunnel failover.
- **Three Operational Modes:**
  - **Mode A (Proactive Readiness):** Standard baseline migration and crypto-agility.
  - **Mode A+ (Elevated Cryptographic Threat — Recommended Current Posture):** Urgent 256-bit signature/curve inventory, highest practical PQC parameters, vendor/firmware audits, and pre-staged offline PSKs/break-glass roots without disrupting production auth.
  - **Mode B (Targeted Active Compromise):** Scoped emergency response split by compromised family (RSA, classical ECC, **module-lattice PQC**, symmetric, or root-of-trust), separating confidentiality (KEX) from authentication (identity) and enforcing hard gating before secret rotation.
- **Cross-Family Diversity & Honest Trade-Offs:** Maps CNSA 2.0 / NIST standards to alternative mathematical families (`SLH-DSA`, `FrodoKEM-1344-SHAKE`, `HQC`, 256-bit symmetric AEAD/PSK) while accurately citing primary sources, including the Sep/Oct 2026 BSI Classic McEliece statement and `rustls 0.23` / `Envoy` / `pg_stat_ssl` ecosystem limits.

## Quick start

### For autonomous coding agents

1. Copy `skills/pqc-migration/SKILL.md` into your agent's skills folder (or point your agent at `AGENTS.md`).
2. Run the static CBOM scanner against a target repository before editing code:

```sh
python3 tools/cbom_scan.py /path/to/target-repo --output cbom-report.json
```

3. Inspect `audit_status` (`PASS`, `FAIL`, or `UNKNOWN`), check `coverage` for skipped files, and execute the matching checklist in `checklists/` alongside `PLAYBOOK.md`.

### For humans & CI pipelines

Run the repository's validation suite:

```sh
python3 -m unittest discover -s tests -v
python3 tools/cbom_scan.py --self-check
bash -n examples/age-pq-backup.sh
```

Gate CI pull requests on critical or high cryptographic regressions (use `--exclude-docs` / `--exclude-tests` or `--exclude` to skip documentation and negative test fixtures):

```sh
python3 tools/cbom_scan.py /path/to/target-repo --fail-on CRITICAL --exclude-docs --exclude-tests
```

## Repository layout

| Path | Purpose |
| :--- | :--- |
| [`PLAYBOOK.md`](PLAYBOOK.md) | Authoritative specification (v1.1.0): guardrails, Dec 2026 context, timelines, CBOM, DB hardening, Mode A / A+ / B, non-NSA stacks, primary references with URLs. |
| [`AGENTS.md`](AGENTS.md) | Drop-in agent instructions and non-negotiable safety rules. |
| [`skills/pqc-migration/SKILL.md`](skills/pqc-migration/SKILL.md) | Portable agent skill for coding agents (Claude Code, Codex, Cursor, Antigravity, and compatible hosts). |
| [`checklists/`](checklists/) | Actionable checklists for [database audits](checklists/database-audit.md), [Mode A](checklists/mode-a-proactive.md), [Mode A+ (Elevated Threat)](checklists/mode-a-plus-elevated.md), and [Mode B](checklists/mode-b-active-compromise.md). |
| [`schemas/`](schemas/) | JSON Schemas (Draft 2020-12) for [CBOM output (v1.1.0)](schemas/cbom.schema.json) and [key-committing AEAD ciphertext envelopes](schemas/envelope-header.schema.json). |
| [`examples/`](examples/) | Verified reference snippets: PostgreSQL 18+, `rustls` (compile-checked & tested), OpenSSH 10.0+/10.6+, WireGuard PSK, atomic `age` v1.4+ backup script, CBOM sample, and AEAD envelope header. |
| [`tools/cbom_scan.py`](tools/cbom_scan.py) | Zero-dependency Python 3 deterministic static CBOM scanner with coverage reporting, secret redaction, and strict schema validation. |
| [`tests/test_cbom_scan.py`](tests/test_cbom_scan.py) | Standard-library test suite covering detection rules, NSA PP-26-4956 inventory, secret redaction, `UNKNOWN` coverage status, schema validation, markdown links, and shell syntax. |

## Scope and limitations

- `PLAYBOOK.md` and `skills/pqc-migration/SKILL.md` are structured specifications for agents and engineers; LLM execution over prose is never strictly deterministic, which is why human approval and wire-level verification are mandatory guardrails.
- `tools/cbom_scan.py` is a deterministic static heuristic scanner. A static `PASS` never certifies live TLS handshakes, cloud KMS policies, or runtime behavior; an `UNKNOWN` status flags incomplete coverage (files exceeding `--max-file-bytes` or unreadable). Running `cbom_scan.py` on this documentation repository itself intentionally triggers findings on negative examples unless `--exclude '*.md'` and `--exclude 'tests/**'` are passed.
- References in `PLAYBOOK.md` Section 9 are verified against primary sources as of December 3, 2026.

## Security & license

- Security issues or cryptographic errors: see [`SECURITY.md`](SECURITY.md).
- Contributions: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- License: [Apache-2.0](LICENSE).
