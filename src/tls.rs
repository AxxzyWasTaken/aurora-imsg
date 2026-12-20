//! Shared TLS client config for Apple endpoints.
//!
//! `gsa.apple.com` and `ess.apple.com` chain to Apple's private "Apple Server
//! Authentication CA" under the Apple Root CA. Non-Apple systems do not ship
//! this root in their default trust store. This module builds a `rustls` root
//! store from WebPKI roots plus the embedded Apple Root CA (`src/adi_apple_root.pem`).

const APPLE_ROOT_PEM: &str = include_str!("adi_apple_root.pem");

/// Root store trusting WebPKI roots plus the embedded Apple root.
pub fn apple_root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let certs: Vec<_> = rustls_pemfile::certs(&mut APPLE_ROOT_PEM.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .expect("embedded Apple root pem parses");
    for c in certs {
        roots.add(c).expect("embedded Apple root is a valid cert");
    }
    roots
}

/// rustls ClientConfig trusting WebPKI roots plus the embedded Apple root.
#[allow(deprecated)]
pub fn apple_tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring TLS defaults are valid")
        .with_root_certificates(apple_root_store())
        .with_no_client_auth(),
    )
}

/// Embedded Apple Root CA certificates (DER bytes).
pub fn apple_root_certs_der() -> Vec<Vec<u8>> {
    rustls_pemfile::certs(&mut APPLE_ROOT_PEM.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("embedded Apple root pem parses")
        .into_iter()
        .map(|c| c.as_ref().to_vec())
        .collect()
}

/// Root store trusting ONLY the embedded Apple Root CA (pinned for GSA/ESS/NAC
/// endpoints that chain exclusively to Apple's private CA).
pub fn apple_root_only_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<_> = rustls_pemfile::certs(&mut APPLE_ROOT_PEM.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .expect("embedded Apple root pem parses");
    for c in certs {
        roots.add(c).expect("embedded Apple root is a valid cert");
    }
    roots
}

/// rustls ClientConfig trusting ONLY the embedded Apple Root CA.
#[allow(deprecated)]
pub fn apple_root_only_tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring TLS defaults are valid")
        .with_root_certificates(apple_root_only_store())
        .with_no_client_auth(),
    )
}

/// ureq Agent pinned exclusively to the embedded Apple Root CA with a 30s
/// timeout and redirects disabled (prevents 3xx SSRF redirect bypasses).
pub fn apple_root_only_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(30))
        .redirects(0)
        .tls_config(apple_root_only_tls_config())
        .build()
}

/// ureq Agent on `apple_tls_config()` with a 30s timeout. All crate HTTP
/// clients to Apple endpoints are built from this.
pub fn apple_tls_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(30))
        .tls_config(apple_tls_config())
        .build()
}

/// ureq Agent on `apple_tls_config()` with a 30s timeout and HTTP redirects
/// disabled (for MMCS container requests validated against Apple host policy).
pub fn apple_no_redirect_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(30))
        .redirects(0)
        .tls_config(apple_tls_config())
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_root_stores_and_agents_build() {
        let ders = apple_root_certs_der();
        assert!(!ders.is_empty());
        assert!(apple_root_only_store().len() >= ders.len());
        assert!(apple_root_store().len() > apple_root_only_store().len());
        let _ = apple_root_only_agent();
        let _ = apple_tls_agent();
        let _ = apple_no_redirect_agent();
    }
}
