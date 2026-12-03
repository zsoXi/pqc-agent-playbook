//! Reference Rustls 0.23.27+ (aws-lc-rs) Post-Quantum Hybrid TLS 1.3 Client Config.
//!
//! Cargo.toml:
//!   rustls = { version = "0.23.27", default-features = false, features = ["aws-lc-rs", "prefer-post-quantum", "std"] }
//!
//! Ecosystem warning (sqlx, reqwest, tonic):
//!   Many Rust crates default to `rustls` with the `ring` provider (for example,
//!   sqlx feature `tls-rustls-ring`), which does NOT support RFC 10024 PQC hybrid
//!   KEX. Switch explicitly to `aws-lc-rs` (e.g. `tls-rustls-aws-lc-rs`) and verify
//!   negotiated groups on the wire.
//!
//! Group availability note:
//!   As of rustls 0.23.47 with aws-lc-rs 1.19.0, `default_provider().kx_groups`
//!   exposes `X25519MLKEM768` (not `SecP384r1MLKEM1024`). If 256-bit curves weaken,
//!   `X25519MLKEM768` relies on ML-KEM-768 alone; where policy requires P-384 +
//!   ML-KEM-1024 (`SecP384r1MLKEM1024`), terminate TLS via OpenSSL 3.5+ or encapsulate
//!   traffic inside a PSK-hardened private tunnel.
//!
//! See PLAYBOOK.md Section 3.1.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

/// Build a TLS 1.3-only ClientConfig pinning an internal CA and enforcing
/// RFC 10024 post-quantum hybrid key exchange (X25519MLKEM768) via aws-lc-rs.
pub fn build_pqc_tls13_client_config(
    internal_roots: RootCertStore,
) -> Result<ClientConfig, rustls::Error> {
    let mut provider = aws_lc_rs::default_provider();

    // Retain only post-quantum hybrid key-exchange groups (no classical fallback).
    provider
        .kx_groups
        .retain(|g| matches!(g.name(), rustls::NamedGroup::X25519MLKEM768));

    assert!(
        !provider.kx_groups.is_empty(),
        "aws-lc-rs provider missing X25519MLKEM768; upgrade rustls/aws-lc-rs"
    );

    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(internal_roots)
        .with_no_client_auth();

    Ok(config)
}
