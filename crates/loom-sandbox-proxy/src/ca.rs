#![allow(deprecated)] // ring provider is required; post-quantum advisory does not affect sandbox CA MITM.
//! Session-scoped temporary CA and TLS MITM configuration for credential injection.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use loom_sandbox_core::SandboxError;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

type LeafCertificate = (Vec<CertificateDer<'static>>, Vec<u8>);

/// Per-session temporary certificate authority used to MITM allowlisted HTTPS
/// traffic for credential placeholder substitution.
pub struct SessionCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    pem: String,
    leaf_cache: Mutex<std::collections::HashMap<String, LeafCertificate>>,
}

impl std::fmt::Debug for SessionCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCa").finish()
    }
}

impl SessionCa {
    pub fn generate() -> Result<Self, SandboxError> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|err| SandboxError::execution(format!("create session CA params: {err}")))?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Loom Sandbox Session CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Loom Sandbox");
        let key = KeyPair::generate()
            .map_err(|err| SandboxError::execution(format!("generate session CA key: {err}")))?;
        let cert = params
            .self_signed(&key)
            .map_err(|err| SandboxError::execution(format!("self-sign session CA: {err}")))?;
        let pem = cert.pem();
        Ok(Self {
            ca_cert: cert,
            ca_key: key,
            pem,
            leaf_cache: Mutex::new(std::collections::HashMap::new()),
        })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    pub fn ca_der(&self) -> CertificateDer<'static> {
        self.ca_cert.der().clone()
    }

    /// Write a trust bundle containing the host's native roots plus the
    /// session CA into `dir`. Clients whose `SSL_CERT_FILE`/`CURL_CA_BUNDLE`
    /// variable *replaces* the default trust store must still trust raw
    /// (non-MITM) tunnels to allowlisted hosts, so the session CA alone is not
    /// sufficient.
    pub fn write_pem(&self, dir: &Path) -> Result<PathBuf, SandboxError> {
        std::fs::create_dir_all(dir).map_err(|err| {
            SandboxError::execution(format!("create CA dir {}: {err}", dir.display()))
        })?;
        let path = dir.join("loom-sandbox-ca.pem");
        std::fs::write(&path, self.bundle_pem())
            .map_err(|err| SandboxError::execution(format!("write CA pem: {err}")))?;
        Ok(path)
    }

    /// PEM bundle = native system roots (if available) + this session CA.
    pub fn bundle_pem(&self) -> String {
        let mut out = native_roots_pem().clone();
        out.push_str(&self.pem);
        out
    }

    fn leaf_for(
        &self,
        host: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, Vec<u8>), SandboxError> {
        if let Ok(cache) = self.leaf_cache.lock()
            && let Some(entry) = cache.get(host)
        {
            return Ok(entry.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|err| SandboxError::execution(format!("leaf cert params: {err}")))?;
        params.is_ca = IsCa::ExplicitNoCa;
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_string());
        let key = KeyPair::generate()
            .map_err(|err| SandboxError::execution(format!("generate leaf key: {err}")))?;
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|err| SandboxError::execution(format!("sign leaf cert for {host}: {err}")))?;
        let chain = vec![cert.der().clone(), self.ca_der()];
        let key_der = key.serialize_der();
        let entry = (chain, key_der);
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.insert(host.to_string(), entry.clone());
        }
        Ok(entry)
    }

    pub fn server_config_for(&self, host: &str) -> Result<Arc<ServerConfig>, SandboxError> {
        let (chain, key_der) = self.leaf_for(host)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| SandboxError::execution(format!("TLS server versions: {err}")))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|err| SandboxError::execution(format!("build TLS server config: {err}")))?;
        Ok(Arc::new(config))
    }
}

fn native_roots_pem() -> &'static String {
    static ROOTS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut out = String::new();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            out.push_str(&pem_encode_cert(cert.as_ref()));
        }
        out
    })
}

fn pem_encode_cert(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(der.len().div_ceil(3) * 4);
    let mut index = 0;
    while index < der.len() {
        let b0 = der[index];
        let b1 = der.get(index + 1).copied();
        let b2 = der.get(index + 2).copied();
        encoded.push(TABLE[(b0 >> 2) as usize] as char);
        encoded.push(TABLE[(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)) as usize] as char);
        if let Some(b1) = b1 {
            encoded.push(TABLE[(((b1 & 0x0f) << 2) | (b2.unwrap_or(0) >> 6)) as usize] as char);
            if let Some(b2) = b2 {
                encoded.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                encoded.push('=');
            }
        } else {
            encoded.push('=');
            encoded.push('=');
        }
        index += 3;
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Build an upstream TLS client config trusting system roots plus optional extra
/// PEM root certificates (used for tests and internal CAs).
pub fn upstream_client_config(extra_roots_pem: Option<&str>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(pem) = extra_roots_pem {
        let mut reader = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader).flatten() {
            let _ = roots.add(cert);
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions supported by ring provider");
    Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_contains_native_roots_and_session_ca() {
        let ca = SessionCa::generate().unwrap();
        let bundle = ca.bundle_pem();
        let certs: Vec<_> = rustls_pemfile::certs(&mut bundle.as_bytes())
            .flatten()
            .collect();
        assert!(!certs.is_empty());
        assert!(bundle.contains("BEGIN CERTIFICATE"));
        assert!(bundle.ends_with(ca.pem()));
    }
}
