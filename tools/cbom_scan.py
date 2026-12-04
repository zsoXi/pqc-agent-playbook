#!/usr/bin/env python3
"""Zero-dependency static Cryptographic Bill of Materials (CBOM) scanner.

Scans a repository for classical asymmetric primitives, weak TLS/DB settings,
rustls/ring traps, classical key wrapping, legacy curves/signatures (including
NSA PP-26-4956 inventory targets), legacy backup encryption, and key artifacts,
emitting deterministic JSON conforming to schemas/cbom.schema.json (v1.1.0).

Audit status semantics:
  FAIL    - One or more CRITICAL or HIGH findings detected.
  UNKNOWN - Zero CRITICAL/HIGH findings, but one or more files were skipped
            due to size limit or read error (incomplete coverage).
  PASS    - Zero CRITICAL/HIGH findings and zero skipped-size/read-error files.
            (Static PASS never certifies wire-level PQC compliance alone.)

Exit codes:
  0 - Scan completed with no findings at or above --fail-on (or --fail-on omitted).
  1 - Usage, I/O, or self-check error.
  2 - One or more findings met or exceeded the --fail-on threshold.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.1.0"

RISK_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
}

DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_LOCKFILE_BYTES = 50 * 1024 * 1024

KEY_ARTIFACT_EXTS = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".crt",
    ".cer",
}

NON_SECRET_ENV_SUFFIXES = (".env.example", ".env.template", ".env.sample", ".env.dist")

TEST_PATH_MARKERS = ("/tests/", "/test/", "/__tests__/", "/fixtures/")
TEST_FILE_PATTERNS = ("test_*.py", "*_test.py", "*_test.rs", "*_test.go", "*.test.ts", "*.spec.ts", "*.test.js", "*.spec.js")
DOC_EXTS = {".md", ".rst", ".txt", ".adoc"}

DEPENDENCY_FILENAMES = {
    "Cargo.toml",
    "Cargo.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "go.mod",
    "go.sum",
}

FLAGGED_DEPS = (
    "ed25519-dalek",
    "x25519-dalek",
    "@noble/curves",
    "@noble/ed25519",
    "jsonwebtoken",
    "pycryptodome",
    "cryptography",
    "node-forge",
    "tweetnacl",
    "secp256k1",
    "elliptic",
    "openssl",
    "jose",
    "p256",
    "k256",
    "ring",
    "rsa",
)

DEP_PATTERN = re.compile(
    r"""(?i)(?:^|[\s"'\[,/])("""
    + "|".join(re.escape(dep) for dep in FLAGGED_DEPS)
    + r""")(?:[\s"'\]=:<>~^,]|$)"""
)

RUSTLS_RING_PATTERN = re.compile(
    r"""(?i)\btls-rustls-ring\b|\brustls-tls-webpki-roots(?!-no-provider)\b"""
)
NATIVE_TLS_PATTERN = re.compile(r"""(?i)\b(?:native-tls|runtime-tokio-native-tls|tls-native-tls)\b""")

COMMENT_LINE_PATTERN = re.compile(r"^\s*(?://|#|;|/\*|\*)")
PEM_PARSER_CALL_PATTERN = re.compile(
    r"""(?i)\b(?:strip_prefix|strip_suffix|starts_with|ends_with|contains|replace|find)\s*\("""
)

LINE_RULES: tuple[dict[str, Any], ...] = (
    {
        "pattern": re.compile(r"(?i)\bsslmode\s*=\s*(disable|allow|prefer|require)\b"),
        "category": "database_transport",
        "primitive": "PG_SSLMODE_UNVERIFIED",
        "risk": "CRITICAL",
        "remediation": "HYBRID_PQC_OR_PSK_TUNNEL",
        "notes": "Require sslmode=verify-full (unless strictly local Unix socket or audited PSK tunnel) with TLS 1.3 hybrid KEX.",
        "skip_comments": True,
    },
    {
        "pattern": re.compile(
            r"(?i)\b(TLSv1(?:\.[012]|(?![.\d]))|TLS_?1_[012]|SSLv[23]|ssl_min_protocol_version\s*=\s*['\"]?TLSv1\.[012])\b"
        ),
        "category": "transport_tls",
        "primitive": "LEGACY_TLS_PROTOCOL",
        "risk": "HIGH",
        "remediation": "ENFORCE_TLS_1_3_HYBRID_KEX",
        "notes": "Disable TLS 1.2 and below; enforce TLS 1.3 with RFC 10024 hybrid key exchange.",
    },
    {
        "pattern": re.compile(
            r"(?i)^\s*ssl_ecdh_curve\s*[=\s]?\s*['\"]?(?!.*MLKEM)[^\n#]*(?:X25519|prime256v1|secp256r1)"
        ),
        "category": "transport_tls",
        "primitive": "CLASSICAL_ONLY_ECDH_CURVE",
        "risk": "HIGH",
        "remediation": "ENFORCE_TLS_1_3_HYBRID_KEX",
        "notes": "Classical-only ECDH curve list without PQC hybrid KEX; migrate to TLS 1.3 RFC 10024 groups (SecP384r1MLKEM1024 / X25519MLKEM768).",
    },
    {
        "pattern": re.compile(
            r"(?i)^\s*ssl_groups\s*=\s*['\"](?!.*MLKEM)[^'\"]*(?:X25519|prime256v1|secp256r1)[^'\"]*['\"]"
        ),
        "category": "database_transport",
        "primitive": "PG_SSL_GROUPS_CLASSICAL_ONLY",
        "risk": "HIGH",
        "remediation": "HYBRID_PQC_OR_PSK_TUNNEL",
        "notes": "PostgreSQL ssl_groups omits RFC 10024 PQC hybrid groups; configure SecP384r1MLKEM1024:X25519MLKEM768.",
    },
    {
        "pattern": re.compile(r"(?i)\b(RSA[-_]?OAEP|RSAES[-_]?OAEP|PKCS1v15|ECIES)\b"),
        "category": "envelope_key_wrapping",
        "primitive": "CLASSICAL_ASYMMETRIC_KEY_WRAP",
        "risk": "CRITICAL",
        "remediation": "MIGRATE_SYMMETRIC_OR_HYBRID_KEM_WRAP",
        "notes": "Replace RSA-OAEP or classical ECC key wrapping with symmetric KEK wrapping or hybrid ML-KEM/FrodoKEM.",
    },
    {
        "pattern": re.compile(
            r"""(?i)(?:alg(?:orithm)?['"]?\s*[:=]\s*['"]?|Algorithm::)(RS256|RS384|RS512|PS256|PS384|PS512|ES256K|ES256|EdDSA)\b"""
        ),
        "category": "auth_tokens",
        "primitive": "JWT_CLASSICAL_ASYMMETRIC_SIGNING",
        "risk": "HIGH",
        "remediation": "MIGRATE_TOKEN_SIGNING",
        "notes": "Audit asymmetric token signing. Use PQC/hybrid signatures for multi-verifier tokens or symmetric MACs strictly within a single trust domain.",
    },
    {
        "pattern": re.compile(r"(?i)\b(secp256k1|BLS12[-_]?381|ES256K)\b"),
        "category": "iac_pki_curve",
        "primitive": "NON_CNSA_OR_256BIT_CURVE",
        "risk": "HIGH",
        "remediation": "MIGRATE_LEGACY_CURVE_OR_SIGNATURE",
        "notes": "Inventory non-CNSA / 256-bit curve usage per NSA PP-26-4956 and plan transition to P-384+ hybrids or PQC signatures.",
    },
    {
        "pattern": re.compile(
            r"""(?i)\b(ecdsa_curve\s*=\s*['"]P256['"]|algorithm\s*=\s*['"]RSA['"]|resource\s+['"]tls_private_key['"])"""
        ),
        "category": "iac_pki_curve",
        "primitive": "IAC_CLASSICAL_PKI_KEY",
        "risk": "HIGH",
        "remediation": "MIGRATE_LEGACY_CURVE_OR_SIGNATURE",
        "notes": "IaC provisions classical RSA or P-256 key material; upgrade transitional roots to P-384 and plan PQC dual-signing.",
    },
    {
        "pattern": re.compile(
            r"\b(ed25519_dalek|x25519_dalek|rsa::(?:Oaep|Pkcs1v15|RsaPrivateKey|RsaPublicKey)|p256::|k256::|crypto/(?:rsa|ecdsa|ed25519))\b"
        ),
        "category": "source_crypto_usage",
        "primitive": "SOURCE_CLASSICAL_ASYMMETRIC_IMPORT",
        "risk": "HIGH",
        "remediation": "MIGRATE_LEGACY_CURVE_OR_SIGNATURE",
        "notes": "Direct source-level classical asymmetric primitive usage detected; inventory call sites and migrate to hybrid/PQC.",
    },
    {
        "pattern": re.compile(r"\b(ssh-ed25519|ecdsa-sha2-nistp256|ssh-dss|ssh-rsa)\b"),
        "category": "ssh_auth",
        "primitive": "SSH_CLASSICAL_KEY_TYPE",
        "risk": "HIGH",
        "remediation": "UPGRADE_OPENSSH_PQC",
        "notes": "Classical SSH host/user key type detected; evaluate OpenSSH 10.6+ ssh-mldsa44-ed25519 or PSK tunnel encapsulation.",
    },
    {
        "pattern": re.compile(
            r"(?i)^\s*KexAlgorithms\s+(?!.*\bmlkem768x25519-sha256\b).+$"
        ),
        "category": "ssh_transport",
        "primitive": "SSH_CLASSICAL_KEX",
        "risk": "HIGH",
        "remediation": "UPGRADE_OPENSSH_PQC",
        "notes": "Upgrade OpenSSH to 10.0+ and enforce mlkem768x25519-sha256 KEX.",
    },
    {
        "pattern": re.compile(r"(?i)\bgpg2?\b[^\n]*(?:--encrypt|-e\b)"),
        "category": "backup_encryption",
        "primitive": "GPG_CLASSICAL_BACKUP",
        "risk": "CRITICAL",
        "remediation": "MIGRATE_AGE_PQC_OR_SYMMETRIC_BACKUP",
        "notes": "Replace classical GPG/RSA backup encryption with symmetric 256-bit AEAD (offline/HSM KEK) or age v1.4+ mlkem768x25519.",
    },
    {
        "pattern": re.compile(r"\bage1(?!pq1)[0-9a-z]{50,}\b"),
        "category": "backup_encryption",
        "primitive": "AGE_CLASSICAL_X25519_RECIPIENT",
        "risk": "HIGH",
        "remediation": "MIGRATE_AGE_PQC_OR_SYMMETRIC_BACKUP",
        "notes": "Upgrade classical X25519 age recipients (age1...) to mlkem768x25519 (age1pq1...) or pure symmetric 256-bit AEAD.",
    },
    {
        "pattern": re.compile(r"(?i)\b(classic[-_\s]?mceliece|mceliece\d+)\b"),
        "category": "deprecated_pqc",
        "primitive": "CLASSIC_MCELIECE_NEW_USAGE",
        "risk": "HIGH",
        "remediation": "REPLACE_DEPRECATED_PRIMITIVE",
        "notes": "German BSI statement (Sep/Oct 2026) advises against Classic McEliece for new developments; prefer ML-KEM, FrodoKEM, or HQC (once standardized).",
    },
    {
        "pattern": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "category": "key_material_artifact",
        "primitive": "EMBEDDED_PRIVATE_KEY_BLOCK",
        "risk": "CRITICAL",
        "remediation": "REMOVE_OR_ROTATE_KEY_ARTIFACT",
        "notes": "Remove embedded private key material from source control, rotate immediately, and store in a KMS or secret manager.",
        "static_evidence": "-----BEGIN [REDACTED] PRIVATE KEY-----",
    },
)

PG_URI_PATTERN = re.compile(r"(?i)\bpostgres(?:ql)?://[^\s'\"`]+")
SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|presharedkey|privatekey)\s*([:=])\s*(['\"]?)[^\s'\",;}{]+\3"
)
JWT_LITERAL_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")


def is_probably_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def redact_snippet(text: str, max_len: int = 160) -> str:
    cleaned = " ".join(text.strip().split())
    cleaned = re.sub(r"(://)([^/\s:@]+):([^/\s@]+)@", r"\1\2:[REDACTED]@", cleaned)
    cleaned = SECRET_ASSIGN_PATTERN.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = JWT_LITERAL_PATTERN.sub("[REDACTED_JWT]", cleaned)
    cleaned = BEARER_PATTERN.sub("Bearer [REDACTED]", cleaned)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def is_secret_env_file(filename: str) -> bool:
    lower = filename.lower()
    if lower.endswith(NON_SECRET_ENV_SUFFIXES):
        return False
    return lower == ".env" or lower.endswith(".env") or lower.startswith(".env.")


def is_test_path(rel_path: str) -> bool:
    padded = "/" + rel_path.lower()
    if any(marker in padded for marker in TEST_PATH_MARKERS):
        return True
    name = Path(rel_path).name.lower()
    return any(fnmatch.fnmatch(name, pat) for pat in TEST_FILE_PATTERNS)


def is_doc_path(rel_path: str) -> bool:
    return Path(rel_path).suffix.lower() in DOC_EXTS


def is_excluded(
    rel_path: str,
    exclude_globs: list[str],
    *,
    exclude_tests: bool = False,
    exclude_docs: bool = False,
) -> bool:
    if exclude_tests and is_test_path(rel_path):
        return True
    if exclude_docs and is_doc_path(rel_path):
        return True
    for pattern in exclude_globs:
        if fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(Path(rel_path).name, pattern):
            return True
    return False


def scan_repository(
    root: Path,
    exclude_globs: list[str] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    *,
    exclude_tests: bool = False,
    exclude_docs: bool = False,
) -> dict[str, Any]:
    root = root.resolve()
    excludes = list(exclude_globs or [])
    findings: list[dict[str, Any]] = []

    coverage = {
        "files_scanned": 0,
        "files_skipped_size": 0,
        "files_skipped_binary": 0,
        "files_skipped_error": 0,
        "files_excluded": 0,
        "max_file_bytes": max_file_bytes,
    }

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            if full_path.is_symlink():
                continue
            rel_path = full_path.relative_to(root).as_posix()

            if is_excluded(
                rel_path,
                excludes,
                exclude_tests=exclude_tests,
                exclude_docs=exclude_docs,
            ):
                coverage["files_excluded"] += 1
                continue

            # Flag live secret .env files by filename without opening contents.
            if is_secret_env_file(filename):
                findings.append(
                    {
                        "file": rel_path,
                        "line": 1,
                        "category": "key_material_artifact",
                        "primitive_detected": "SECRET_ENV_FILE_PRESENT",
                        "risk_level": "CRITICAL",
                        "remediation_mode": "REMOVE_OR_ROTATE_KEY_ARTIFACT",
                        "evidence": f"secret env file (not opened): {rel_path}",
                        "notes": "Live .env file detected; content was intentionally not read. Remove from repository and rotate secrets.",
                    }
                )
                coverage["files_scanned"] += 1
                continue

            suffix = full_path.suffix.lower()
            if suffix in KEY_ARTIFACT_EXTS:
                is_private = suffix in {".key", ".p12", ".pfx", ".jks"}
                findings.append(
                    {
                        "file": rel_path,
                        "line": 1,
                        "category": "key_material_artifact",
                        "primitive_detected": (
                            "KEYSTORE_OR_PRIVATE_KEY_FILE"
                            if is_private
                            else "CERTIFICATE_OR_PEM_FILE"
                        ),
                        "risk_level": "CRITICAL" if is_private else "MEDIUM",
                        "remediation_mode": "REMOVE_OR_ROTATE_KEY_ARTIFACT",
                        "evidence": f"artifact file: {rel_path}",
                        "notes": "Audit certificate/key algorithms (RSA/ECC) and ensure private key material is never committed.",
                    }
                )
                # Never read private key or keystore contents into memory.
                if is_private:
                    coverage["files_scanned"] += 1
                    continue

            try:
                size = full_path.stat().st_size
            except OSError:
                coverage["files_skipped_error"] += 1
                continue

            if size == 0:
                coverage["files_scanned"] += 1
                continue
            size_cap = (
                max(max_file_bytes, MAX_LOCKFILE_BYTES)
                if filename in DEPENDENCY_FILENAMES
                else max_file_bytes
            )
            if size > size_cap:
                coverage["files_skipped_size"] += 1
                continue

            try:
                raw = full_path.read_bytes()
            except OSError:
                coverage["files_skipped_error"] += 1
                continue

            if is_probably_binary(raw):
                coverage["files_skipped_binary"] += 1
                continue

            coverage["files_scanned"] += 1
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()

            if filename in DEPENDENCY_FILENAMES:
                seen_deps: set[str] = set()
                for idx, line in enumerate(lines, start=1):
                    if RUSTLS_RING_PATTERN.search(line):
                        findings.append(
                            {
                                "file": rel_path,
                                "line": idx,
                                "category": "dependency_primitive",
                                "primitive_detected": "RUSTLS_RING_NO_PQC",
                                "risk_level": "HIGH",
                                "remediation_mode": "SWITCH_RUSTLS_AWS_LC_RS",
                                "evidence": redact_snippet(line),
                                "notes": "rustls with ring does not support RFC 10024 PQC hybrid KEX; switch to aws-lc-rs (e.g. tls-rustls-aws-lc-rs).",
                            }
                        )
                    if NATIVE_TLS_PATTERN.search(line):
                        findings.append(
                            {
                                "file": rel_path,
                                "line": idx,
                                "category": "dependency_primitive",
                                "primitive_detected": "NATIVE_TLS_AUDIT_OPENSSL",
                                "risk_level": "MEDIUM",
                                "remediation_mode": "AUDIT_DEPENDENCY_USAGE",
                                "evidence": redact_snippet(line),
                                "notes": "native-tls depends on host OpenSSL/OS TLS; verify OpenSSL 3.5+ with RFC 10024 hybrid KEX or migrate to rustls aws-lc-rs.",
                            }
                        )
                    for match in DEP_PATTERN.finditer(line):
                        dep_name = match.group(1).lower()
                        if dep_name in seen_deps:
                            continue
                        seen_deps.add(dep_name)
                        findings.append(
                            {
                                "file": rel_path,
                                "line": idx,
                                "category": "dependency_primitive",
                                "primitive_detected": (
                                    "DEP_"
                                    + re.sub(r"[^A-Z0-9]+", "_", dep_name.upper()).strip("_")
                                ),
                                "risk_level": "MEDIUM",
                                "remediation_mode": "AUDIT_DEPENDENCY_USAGE",
                                "evidence": redact_snippet(line),
                                "notes": "Audit actual call sites for classical asymmetric primitives (RSA, P-256, X25519, Ed25519, secp256k1).",
                            }
                        )
                continue

            for idx, line in enumerate(lines, start=1):
                is_comment = bool(COMMENT_LINE_PATTERN.match(line))
                matched_db_sslmode = False
                for rule in LINE_RULES:
                    if rule.get("skip_comments") and is_comment:
                        continue
                    if rule["pattern"].search(line):
                        if (
                            rule["primitive"] == "EMBEDDED_PRIVATE_KEY_BLOCK"
                            and PEM_PARSER_CALL_PATTERN.search(line)
                        ):
                            continue
                        if rule["primitive"] == "PG_SSLMODE_UNVERIFIED":
                            matched_db_sslmode = True
                        evidence = rule.get("static_evidence") or redact_snippet(line)
                        findings.append(
                            {
                                "file": rel_path,
                                "line": idx,
                                "category": rule["category"],
                                "primitive_detected": rule["primitive"],
                                "risk_level": rule["risk"],
                                "remediation_mode": rule["remediation"],
                                "evidence": evidence,
                                "notes": rule["notes"],
                            }
                        )

                if not matched_db_sslmode and not is_comment:
                    uri_match = PG_URI_PATTERN.search(line)
                    if uri_match and "sslmode=verify-full" not in uri_match.group(0).lower():
                        findings.append(
                            {
                                "file": rel_path,
                                "line": idx,
                                "category": "database_transport",
                                "primitive_detected": "PG_URI_MISSING_VERIFY_FULL",
                                "risk_level": "HIGH",
                                "remediation_mode": "HYBRID_PQC_OR_PSK_TUNNEL",
                                "evidence": redact_snippet(uri_match.group(0)),
                                "notes": "PostgreSQL URI does not enforce sslmode=verify-full and channel_binding=require.",
                            }
                        )

    by_risk = {level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for item in findings:
        by_risk[item["risk_level"]] += 1

    if by_risk["CRITICAL"] > 0 or by_risk["HIGH"] > 0:
        audit_status = "FAIL"
    elif coverage["files_skipped_size"] > 0 or coverage["files_skipped_error"] > 0:
        audit_status = "UNKNOWN"
    else:
        audit_status = "PASS"

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": root.name or ".",
        "audit_status": audit_status,
        "coverage": coverage,
        "summary": {
            "total": len(findings),
            "by_risk": by_risk,
        },
        "findings": findings,
    }


def validate_cbom_report(report: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Validate a CBOM report dict against schemas/cbom.schema.json using stdlib only."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["Report root must be an object"]

    required_top = set(schema["required"])
    actual_top = set(report.keys())
    missing = required_top - actual_top
    extra = actual_top - set(schema["properties"].keys())
    if missing:
        errors.append(f"Missing top-level fields: {sorted(missing)}")
    if extra:
        errors.append(f"Unexpected top-level fields: {sorted(extra)}")
    if report.get("schema_version") != schema["properties"]["schema_version"]["const"]:
        errors.append("Invalid schema_version")

    gen_at = report.get("generated_at")
    if not isinstance(gen_at, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
        gen_at,
    ):
        errors.append("generated_at must be an ISO-8601 date-time string")

    target = report.get("target")
    if not isinstance(target, str) or not target:
        errors.append("target must be a non-empty string")

    valid_statuses = set(schema["properties"]["audit_status"]["enum"])
    if report.get("audit_status") not in valid_statuses:
        errors.append(f"audit_status invalid: {report.get('audit_status')}")

    cov = report.get("coverage")
    cov_schema = schema["properties"]["coverage"]
    if not isinstance(cov, dict):
        errors.append("coverage must be an object")
    else:
        cov_keys = set(cov.keys())
        req_cov = set(cov_schema["required"])
        if req_cov - cov_keys:
            errors.append(f"coverage missing fields: {sorted(req_cov - cov_keys)}")
        if cov_keys - set(cov_schema["properties"].keys()):
            errors.append(f"coverage has extra fields: {sorted(cov_keys - set(cov_schema['properties'].keys()))}")
        for field, spec in cov_schema["properties"].items():
            if field in cov:
                val = cov[field]
                if not is_strict_int(val) or val < spec["minimum"]:
                    errors.append(f"coverage.{field} must be integer >= {spec['minimum']}")

    summary = report.get("summary")
    findings = report.get("findings")
    if not isinstance(summary, dict) or not isinstance(findings, list):
        errors.append("summary must be object and findings must be array")
        return errors

    if not is_strict_int(summary.get("total")) or summary.get("total") != len(findings):
        errors.append("summary.total does not match len(findings)")

    finding_def = schema["$defs"]["finding"]
    req_finding = set(finding_def["required"])
    allowed_finding = set(finding_def["properties"].keys())
    valid_categories = set(finding_def["properties"]["category"]["enum"])
    valid_risks = set(finding_def["properties"]["risk_level"]["enum"])
    valid_remediations = set(finding_def["properties"]["remediation_mode"]["enum"])

    counts = {level: 0 for level in valid_risks}
    for i, item in enumerate(findings):
        if not isinstance(item, dict):
            errors.append(f"findings[{i}] is not an object")
            continue
        keys = set(item.keys())
        if req_finding - keys:
            errors.append(f"findings[{i}] missing {sorted(req_finding - keys)}")
        if keys - allowed_finding:
            errors.append(f"findings[{i}] has extra keys {sorted(keys - allowed_finding)}")
        if not isinstance(item.get("file"), str) or not item["file"]:
            errors.append(f"findings[{i}].file must be non-empty string")
        if not is_strict_int(item.get("line")) or item["line"] < 1:
            errors.append(f"findings[{i}].line must be integer >= 1")
        if not isinstance(item.get("primitive_detected"), str) or not item["primitive_detected"]:
            errors.append(f"findings[{i}].primitive_detected must be non-empty string")
        if item.get("category") not in valid_categories:
            errors.append(f"findings[{i}].category invalid: {item.get('category')}")
        if item.get("risk_level") not in valid_risks:
            errors.append(f"findings[{i}].risk_level invalid: {item.get('risk_level')}")
        else:
            counts[item["risk_level"]] += 1
        if item.get("remediation_mode") not in valid_remediations:
            errors.append(
                f"findings[{i}].remediation_mode invalid: {item.get('remediation_mode')}"
            )
        if "evidence" in item:
            ev = item["evidence"]
            if not isinstance(ev, str) or len(ev) > finding_def["properties"]["evidence"]["maxLength"]:
                errors.append(f"findings[{i}].evidence invalid length/type")
        if "notes" in item:
            nt = item["notes"]
            if not isinstance(nt, str) or len(nt) > finding_def["properties"]["notes"]["maxLength"]:
                errors.append(f"findings[{i}].notes invalid length/type")

    by_risk = summary.get("by_risk")
    if not isinstance(by_risk, dict) or by_risk != counts:
        errors.append(f"summary.by_risk {by_risk} != computed {counts}")
    elif any(not is_strict_int(v) for v in by_risk.values()):
        errors.append("summary.by_risk values must be strict integers")

    return errors


def validate_envelope_example(envelope: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Validate an envelope-header JSON object against schemas/envelope-header.schema.json."""
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return ["Envelope must be an object"]
    required = set(schema["required"])
    props = schema["properties"]
    keys = set(envelope.keys())
    if required - keys:
        errors.append(f"Envelope missing required fields: {sorted(required - keys)}")
    if keys - set(props.keys()):
        errors.append(f"Envelope has unexpected fields: {sorted(keys - set(props.keys()))}")
    if not is_strict_int(envelope.get("v")) or envelope["v"] < 1:
        errors.append("Envelope field 'v' must be integer >= 1")
    for field in ("alg", "kdf", "kek_wrap"):
        if field in envelope and envelope[field] not in props[field]["enum"]:
            errors.append(f"Envelope field '{field}' invalid: {envelope[field]}")
    for field in ("kek_id", "wrapped_dek", "salt", "key_commitment", "nonce", "ciphertext"):
        if field in envelope:
            val = envelope[field]
            if not isinstance(val, str) or not re.fullmatch(props[field]["pattern"], val):
                errors.append(f"Envelope field '{field}' failed pattern check")
    if not isinstance(envelope.get("aad_context"), str) or not envelope["aad_context"]:
        errors.append("Envelope field 'aad_context' must be a non-empty string")
    return errors


def run_self_check() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    cbom_schema = json.loads((repo_root / "schemas/cbom.schema.json").read_text("utf-8"))
    env_schema = json.loads(
        (repo_root / "schemas/envelope-header.schema.json").read_text("utf-8")
    )
    cbom_sample = json.loads((repo_root / "examples/cbom-sample.json").read_text("utf-8"))
    env_sample = json.loads((repo_root / "examples/envelope-header.json").read_text("utf-8"))

    errors = []
    errors.extend(validate_cbom_report(cbom_sample, cbom_schema))
    errors.extend(validate_envelope_example(env_sample, env_schema))

    if errors:
        for err in errors:
            print(f"SELF-CHECK FAIL: {err}", file=sys.stderr)
        return 1

    print("SELF-CHECK OK: schemas and example JSON artifacts are valid.")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a Cryptographic Bill of Materials (CBOM) JSON report."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to the repository or directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Write CBOM JSON to this file instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=tuple(RISK_ORDER.keys()),
        help="Exit with code 2 if any finding meets or exceeds this risk level.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern (repo-relative path or filename) to exclude. Repeatable.",
    )
    parser.add_argument(
        "--exclude-tests",
        action="store_true",
        help="Exclude test directories and test files (tests/, *_test.*, test_*.py, *.spec.*).",
    )
    parser.add_argument(
        "--exclude-docs",
        action="store_true",
        help="Exclude prose documentation files (*.md, *.rst, *.txt, *.adoc).",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help="Skip regular source/config files larger than this byte threshold and record them in coverage (default: 5242880; dependency lockfiles are scanned up to 50 MiB).",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Validate repository JSON schemas and sample artifacts and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.self_check:
        return run_self_check()

    target = Path(args.target)
    if not target.exists() or not target.is_dir():
        print(f"ERROR: target directory does not exist: {target}", file=sys.stderr)
        return 1

    report = scan_repository(
        target,
        exclude_globs=args.exclude,
        max_file_bytes=args.max_file_bytes,
        exclude_tests=args.exclude_tests,
        exclude_docs=args.exclude_docs,
    )
    rendered = json.dumps(report, indent=2) + "\n"

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.fail_on:
        threshold = RISK_ORDER[args.fail_on]
        for finding in report["findings"]:
            if RISK_ORDER[finding["risk_level"]] >= threshold:
                return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
