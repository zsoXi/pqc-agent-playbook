"""Unit tests for tools/cbom_scan.py, JSON schemas, examples, and markdown links."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import cbom_scan  # noqa: E402


class TestCbomScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.cbom_schema = json.loads(
            (REPO_ROOT / "schemas/cbom.schema.json").read_text("utf-8")
        )
        self.env_schema = json.loads(
            (REPO_ROOT / "schemas/envelope-header.schema.json").read_text("utf-8")
        )

    def test_examples_and_self_check(self) -> None:
        self.assertEqual(cbom_scan.run_self_check(), 0)

    def test_detects_weak_db_tls_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pg_scheme = "postgres" + "://"
            pg_long = "postgresql" + "://"
            creds_a = "app" + ":" + "supersecret" + "@"
            creds_b = "rep" + ":" + "topsecret" + "@"
            creds_c = "ok" + ":" + "pw" + "@"
            (root / "db.conf").write_text(
                f"DATABASE_URL={pg_scheme}{creds_a}db.example.com:5432/prod?sslmode=require\n"
                f"REPLICA_URL={pg_long}{creds_b}rep.example.com:5432/prod\n"
                f"SAFE_URL={pg_long}{creds_c}db.example.com:5432/prod?sslmode=verify-full&channel_binding=require\n"
                "sslmode=disable password=leaked_pw_12345\n",
                encoding="utf-8",
            )
            report = cbom_scan.scan_repository(root)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["audit_status"], "FAIL")

            primitives = {f["primitive_detected"] for f in report["findings"]}
            self.assertIn("PG_SSLMODE_UNVERIFIED", primitives)
            self.assertIn("PG_URI_MISSING_VERIFY_FULL", primitives)
            self.assertEqual(len(report["findings"]), 3)

            blob = json.dumps(report)
            self.assertNotIn("supersecret", blob)
            self.assertNotIn("topsecret", blob)
            self.assertNotIn("leaked_pw_12345", blob)

    def test_detects_nsa_pp26_inventory_and_rustls_ring_and_source_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "authorized_keys").write_text(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey ops@example.com\n"
                "ecdsa-sha2-nistp256 AAAAE2VjZHNhExample ops@example.com\n"
                "ssh-dss AAAAB3NzaC1kc3MExample ops@example.com\n",
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "ssl_ecdh_curve X25519:prime256v1;\n",
                encoding="utf-8",
            )
            (root / "postgresql.conf").write_text(
                "ssl_groups = 'X25519:prime256v1'\n",
                encoding="utf-8",
            )
            (root / "main.tf").write_text(
                'resource "tls_private_key" "ca" {\n'
                '  algorithm   = "ECDSA"\n'
                '  ecdsa_curve = "P256"\n'
                "}\n",
                encoding="utf-8",
            )
            (root / "crypto.rs").write_text(
                "use ed25519_dalek::SigningKey;\n"
                "use rsa::Oaep;\n"
                "// ES256K secp256k1 BLS12-381\n",
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[dependencies]\n'
                'sqlx = { version = "0.8", features = ["runtime-tokio", "tls-rustls-ring"] }\n'
                'reqwest = { version = "0.12", features = ["native-tls"] }\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                '{"dependencies": {"tweetnacl": "^1.0.3", "elliptic": "^6.5.4"}}\n',
                encoding="utf-8",
            )

            report = cbom_scan.scan_repository(root)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["audit_status"], "FAIL")

            primitives = {f["primitive_detected"] for f in report["findings"]}
            for expected in (
                "SSH_CLASSICAL_KEY_TYPE",
                "CLASSICAL_ONLY_ECDH_CURVE",
                "PG_SSL_GROUPS_CLASSICAL_ONLY",
                "IAC_CLASSICAL_PKI_KEY",
                "SOURCE_CLASSICAL_ASYMMETRIC_IMPORT",
                "NON_CNSA_OR_256BIT_CURVE",
                "RUSTLS_RING_NO_PQC",
                "NATIVE_TLS_AUDIT_OPENSSL",
                "DEP_TWEETNACL",
                "DEP_ELLIPTIC",
            ):
                self.assertIn(expected, primitives, f"Missing expected detection: {expected}")

    def test_detects_crypto_findings_and_ignores_pq_age(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "backup.sh").write_text(
                "gpg --encrypt --recipient ops@example.com dump.sql\n"
                "age -r age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p dump.sql\n"
                "age -r age1pq1" + ("a" * 80) + " dump.sql\n",
                encoding="utf-8",
            )
            (root / "auth.ts").write_text(
                "jwt.sign(payload, key, { algorithm: 'RS256' });\n",
                encoding="utf-8",
            )
            (root / "wrap.rs").write_text(
                "// Legacy RSA-OAEP key wrapping\n",
                encoding="utf-8",
            )
            (root / "pqc.md").write_text(
                "Proposal: use Classic McEliece for new transport.\n",
                encoding="utf-8",
            )
            (root / "sshd.conf").write_text(
                "KexAlgorithms curve25519-sha256\n",
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[dependencies]\nrsa = "0.9"\ned25519-dalek = "2"\n',
                encoding="utf-8",
            )

            report = cbom_scan.scan_repository(root)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])

            primitives = {f["primitive_detected"] for f in report["findings"]}
            self.assertIn("GPG_CLASSICAL_BACKUP", primitives)
            self.assertIn("AGE_CLASSICAL_X25519_RECIPIENT", primitives)
            self.assertIn("JWT_CLASSICAL_ASYMMETRIC_SIGNING", primitives)
            self.assertIn("CLASSICAL_ASYMMETRIC_KEY_WRAP", primitives)
            self.assertIn("CLASSIC_MCELIECE_NEW_USAGE", primitives)
            self.assertIn("SSH_CLASSICAL_KEX", primitives)
            self.assertIn("DEP_RSA", primitives)
            self.assertIn("DEP_ED25519_DALEK", primitives)

            age_findings = [
                f
                for f in report["findings"]
                if f["primitive_detected"] == "AGE_CLASSICAL_X25519_RECIPIENT"
            ]
            self.assertEqual(len(age_findings), 1)
            self.assertEqual(age_findings[0]["line"], 2)

    def test_audit_status_unknown_when_files_skipped_by_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.txt").write_text("TLS 1.3 SecP384r1MLKEM1024\n", encoding="utf-8")
            (root / "huge.txt").write_text("A" * 5000, encoding="utf-8")
            report = cbom_scan.scan_repository(root, max_file_bytes=1024)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["audit_status"], "UNKNOWN")
            self.assertEqual(report["coverage"]["files_skipped_size"], 1)

    def test_large_lockfile_not_skipped_by_regular_size_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            padding = "// " + ("x" * 2000) + "\n"
            (root / "package-lock.json").write_text(
                padding + '{"packages": {"node_modules/tweetnacl": {}}}\n',
                encoding="utf-8",
            )
            report = cbom_scan.scan_repository(root, max_file_bytes=512)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["coverage"]["files_skipped_size"], 0)
            primitives = {f["primitive_detected"] for f in report["findings"]}
            self.assertIn("DEP_TWEETNACL", primitives)

    def test_exclude_glob_works_and_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs.md").write_text("sslmode=disable\n", encoding="utf-8")
            (root / "clean.conf").write_text("ssl_groups = 'SecP384r1MLKEM1024'\n", encoding="utf-8")
            report = cbom_scan.scan_repository(root, exclude_globs=["*.md"])
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["audit_status"], "PASS")
            self.assertEqual(report["coverage"]["files_excluded"], 1)
            self.assertEqual(report["summary"]["total"], 0)

    def test_private_key_blocks_are_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            begin_marker = "-----BEGIN " + "RSA PRIVATE KEY-----"
            end_marker = "-----END " + "RSA PRIVATE KEY-----"
            pem = f"{begin_marker}\nMIIEFAKEKEYDATA00000000000000000000\n{end_marker}\n"
            (root / "leaked.txt").write_text(pem, encoding="utf-8")
            report = cbom_scan.scan_repository(root)
            self.assertEqual(len(report["findings"]), 1)
            self.assertEqual(
                report["findings"][0]["evidence"],
                "-----BEGIN [REDACTED] PRIVATE KEY-----",
            )
            self.assertNotIn("MIIEFAKEKEYDATA", json.dumps(report))

    def test_no_false_positives_on_tlsv13_mlkem_no_provider_comments_and_pem_parsers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text(
                "ssl_protocols TLSv1.3;\n"
                "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768;\n",
                encoding="utf-8",
            )
            (root / "postgresql.conf").write_text(
                "ssl_min_protocol_version = 'TLSv1.3'\n"
                "ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768'\n",
                encoding="utf-8",
            )
            (root / "stunnel.conf").write_text(
                "sslVersion = TLSv1.3\n",
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[dependencies]\n'
                'reqwest = { version = "0.12", default-features = false, features = ["rustls-tls-webpki-roots-no-provider"] }\n',
                encoding="utf-8",
            )
            begin_marker = "-----BEGIN " + "PRIVATE KEY-----"
            (root / "parser.rs").write_text(
                "// Remote sslmode=disable is always overridden to VerifyFull.\n"
                f'let body = pem.strip_prefix("{begin_marker}")?;\n',
                encoding="utf-8",
            )

            report = cbom_scan.scan_repository(root)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["audit_status"], "PASS")

    def test_live_env_and_key_files_flagged_without_reading_contents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("DATABASE_URL=secret_never_read_123\nsslmode=disable\n", encoding="utf-8")
            (root / "prod.key").write_text("SUPER_SECRET_KEY_BODY_NEVER_READ\n", encoding="utf-8")
            (root / "api.env.example").write_text("sslmode=verify-full\n", encoding="utf-8")

            report = cbom_scan.scan_repository(root)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            primitives = {f["primitive_detected"] for f in report["findings"]}
            self.assertIn("SECRET_ENV_FILE_PRESENT", primitives)
            self.assertIn("KEYSTORE_OR_PRIVATE_KEY_FILE", primitives)
            self.assertNotIn("PG_SSLMODE_UNVERIFIED", primitives)
            blob = json.dumps(report)
            self.assertNotIn("secret_never_read_123", blob)
            self.assertNotIn("SUPER_SECRET_KEY_BODY_NEVER_READ", blob)

    def test_exclude_tests_and_exclude_docs_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests/test_db.py").write_text("sslmode=disable\n", encoding="utf-8")
            (root / "README.md").write_text("sslmode=require\n", encoding="utf-8")
            (root / "app.conf").write_text("ssl_protocols TLSv1.3;\n", encoding="utf-8")

            report = cbom_scan.scan_repository(root, exclude_tests=True, exclude_docs=True)
            self.assertEqual(cbom_scan.validate_cbom_report(report, self.cbom_schema), [])
            self.assertEqual(report["audit_status"], "PASS")
            self.assertEqual(report["coverage"]["files_excluded"], 2)
            self.assertEqual(report["findings"], [])

    def test_schema_validator_rejects_booleans_and_bad_dates(self) -> None:
        bad = json.loads((REPO_ROOT / "examples/cbom-sample.json").read_text("utf-8"))
        bad["generated_at"] = "not-a-date"
        bad["findings"][0]["line"] = True
        errors = cbom_scan.validate_cbom_report(bad, self.cbom_schema)
        self.assertGreaterEqual(len(errors), 2)

    def test_cli_fail_on_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.txt").write_text("TLS 1.3 X25519MLKEM768\n", encoding="utf-8")
            rc_clean = cbom_scan.main(
                [str(root), "--fail-on", "HIGH", "-o", str(root / "out.json")]
            )
            self.assertEqual(rc_clean, 0)

            (root / "bad.conf").write_text("sslmode=disable\n", encoding="utf-8")
            rc_fail = cbom_scan.main(
                [str(root), "--fail-on", "CRITICAL", "-o", str(root / "out.json")]
            )
            self.assertEqual(rc_fail, 2)

    def test_internal_markdown_links_resolve(self) -> None:
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for md_file in sorted(REPO_ROOT.rglob("*.md")):
            text = md_file.read_text("utf-8")
            for raw_target in link_re.findall(text):
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = raw_target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (md_file.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link '{raw_target}' in {md_file.relative_to(REPO_ROOT)}",
                )

    def test_shell_example_syntax(self) -> None:
        script = REPO_ROOT / "examples/age-pq-backup.sh"
        result = subprocess.run(
            ["bash", "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
