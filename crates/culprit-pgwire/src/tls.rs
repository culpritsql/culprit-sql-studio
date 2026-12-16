//! Driver TLS configuration. The host classifies refusals for its selected route.
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

pub enum TlsFailure {
    Setup(String),
    UnreadableCa { path: String, detail: String },
    InvalidCa { path: String, detail: String },
}

pub fn connector(verification: Verification, root_cert: Option<&str>) -> Result<MakeRustlsConnect, TlsFailure> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| TlsFailure::Setup(error.to_string()))?;
    let config = match verification {
        Verification::None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
            .with_no_client_auth(),
        Verification::Chain => {
            let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots(root_cert)?), provider)
                .build()
                .map_err(|error| TlsFailure::Setup(error.to_string()))?;
            builder.dangerous().with_custom_certificate_verifier(Arc::new(IgnoreHostname(inner))).with_no_client_auth()
        }
        Verification::Full => builder.with_root_certificates(roots(root_cert)?).with_no_client_auth(),
    };
    Ok(MakeRustlsConnect::new(config))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verification {
    None,
    Chain,
    Full,
}

pub fn roots(configured_pem: Option<&str>) -> Result<RootCertStore, TlsFailure> {
    let Some(path) = configured_pem else {
        return Ok(RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()));
    };
    let mut store = RootCertStore::empty();
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|error| TlsFailure::UnreadableCa { path: path.into(), detail: error.to_string() })?;
    let invalid = |detail| TlsFailure::InvalidCa { path: path.into(), detail };
    for cert in certs {
        let cert = cert.map_err(|error| invalid(pem_reason(&error)))?;
        store.add(cert).map_err(|e| invalid(e.to_string()))?;
    }
    if store.is_empty() {
        return Err(invalid("no certificates found".into()));
    }
    Ok(store)
}

/// Category only. The section line, the end marker, and a rejected base64 byte
/// stay out of the detail the host attaches.
fn pem_reason(error: &rustls_pki_types::pem::Error) -> String {
    use rustls_pki_types::pem::Error;
    match error {
        Error::IllegalSectionStart { .. } => "illegal section start".into(),
        Error::MissingSectionEnd { .. } => "missing section end marker".into(),
        Error::Base64Decode(_) => "base64 decode error".into(),
        Error::Io(error) => format!("I/O error: {error}"),
        Error::NoItemsFound => "no items found".into(),
        Error::SectionTooLarge => "PEM section exceeds maximum allowed size of 256 MB".into(),
        _ => "invalid PEM".into(),
    }
}

/// libpq's `prefer` / `require`: encrypt the connection without authenticating the server.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// libpq's `verify-ca`: the chain must lead to a trusted root, the host name is not checked.
#[derive(Debug)]
struct IgnoreHostname(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for IgnoreHostname {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_root_certificate_does_not_repeat_its_text() {
        let dir = std::env::temp_dir().join(format!("culprit-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.pem");
        let canary = "CANARY_CA_LINE_9f3a";
        std::fs::write(&path, format!("-----BEGIN {canary}\n")).unwrap();
        let detail = match roots(Some(path.to_str().unwrap())).unwrap_err() {
            TlsFailure::InvalidCa { detail, .. } | TlsFailure::UnreadableCa { detail, .. } => detail,
            TlsFailure::Setup(detail) => detail,
        };
        // `pem::Error` prints the rejected line as `Vec<u8>` debug, so the
        // letters never appear; the decimal bytes are the same text.
        let decimal = canary.bytes().map(|byte| byte.to_string()).collect::<Vec<_>>().join(", ");
        assert!(!detail.contains(canary), "{detail}");
        assert!(!detail.contains(&decimal), "{detail}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_section_end_does_not_repeat_its_text() {
        let detail = detail_of(&format!("-----BEGIN {CANARY}-----\n"));
        let decimal = CANARY.bytes().map(|byte| byte.to_string()).collect::<Vec<_>>().join(", ");
        assert!(!detail.contains(CANARY), "{detail}");
        assert!(!detail.contains(&decimal), "{detail}");
    }

    #[test]
    fn a_bad_certificate_encoding_does_not_repeat_its_byte() {
        let detail = detail_of(&format!("-----BEGIN CERTIFICATE-----\n{CANARY}\n-----END CERTIFICATE-----\n"));
        assert!(!detail.contains(CANARY), "{detail}");
        assert!(!detail.contains("InvalidCharacter"), "{detail}");
    }

    const CANARY: &str = "CANARY_CA_LINE_9f3a";

    fn detail_of(pem: &str) -> String {
        let dir = std::env::temp_dir().join(format!("culprit-ca-{}-{}", std::process::id(), pem.len()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.pem");
        std::fs::write(&path, pem).unwrap();
        let detail = match roots(Some(path.to_str().unwrap())).unwrap_err() {
            TlsFailure::InvalidCa { detail, .. } | TlsFailure::UnreadableCa { detail, .. } => detail,
            TlsFailure::Setup(detail) => detail,
        };
        let _ = std::fs::remove_dir_all(&dir);
        detail
    }
}
