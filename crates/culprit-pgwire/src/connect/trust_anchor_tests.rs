use super::*;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, TrustAnchor};
use std::{collections::HashSet, fs, path::PathBuf};

type AnchorId<'a> = (&'a [u8], &'a [u8]);

fn anchor_ids<'a>(anchors: &'a [TrustAnchor<'_>]) -> HashSet<AnchorId<'a>> {
    anchors.iter().map(|anchor| (anchor.subject.as_ref(), anchor.subject_public_key_info.as_ref())).collect()
}

#[test]
fn unconfigured_store_contains_exactly_the_bundled_roots() {
    let store = roots(None).unwrap();
    assert_eq!(store.roots.as_slice(), webpki_roots::TLS_SERVER_ROOTS);
}

#[test]
fn configured_store_contains_exactly_the_ca_file() {
    let bundled = webpki_roots::TLS_SERVER_ROOTS;
    let rds = concat!(env!("CARGO_MANIFEST_DIR"), "/../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
    assert_file_anchors(rds);

    let directory = TemporaryDirectory::new();
    let private_ca = directory.0.join("private-ca.pem");
    fs::write(&private_ca, synthetic_ca_pem()).unwrap();
    let private_store = assert_file_anchors(private_ca.to_str().unwrap());
    assert_eq!(private_store.len(), 1);
    assert!(anchor_ids(&private_store.roots).is_disjoint(&anchor_ids(bundled)));
}

fn assert_file_anchors(path: &str) -> RootCertStore {
    let certificates =
        CertificateDer::pem_file_iter(path).unwrap().collect::<std::result::Result<Vec<_>, _>>().unwrap();
    let certificate_count = certificates.len();
    let mut expected = RootCertStore::empty();
    let (added, rejected) = expected.add_parsable_certificates(certificates);
    assert_eq!((added, rejected), (certificate_count, 0));
    assert_ne!(certificate_count, 0);

    let store = roots(Some(path)).unwrap();
    assert_eq!(store.len(), certificate_count);
    assert_eq!(anchor_ids(&store.roots), anchor_ids(&expected.roots));
    store
}

#[test]
fn invalid_ca_files_fail_without_falling_back_to_bundled_roots() {
    let directory = TemporaryDirectory::new();
    let unreadable = directory.0.join("missing.pem");
    let empty = directory.0.join("empty.pem");
    let malformed = directory.0.join("malformed.pem");
    fs::write(&empty, "").unwrap();
    fs::write(&malformed, "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n").unwrap();

    for path in [unreadable, empty, malformed] {
        assert!(roots(Some(path.to_str().unwrap())).is_err(), "{}", path.display());
    }
}

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        let mut nonce = [0; 8];
        rustls::crypto::ring::default_provider().secure_random.fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("culprit-pgwire-{:016x}", u64::from_ne_bytes(nonce)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Build and sign one self-signed X.509 CA using the existing Rustls provider.
// The validity is encoded for the parser. The anchor tests never read a clock.
fn synthetic_ca_pem() -> String {
    const ED25519: &[u8] = b"\x30\x05\x06\x03\x2b\x65\x70";
    const PKCS8_ED25519_SEED_HEADER: &[u8] = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
    const VERSION_3: &[u8] = b"\xa0\x03\x02\x01\x02";
    const SERIAL: &[u8] = b"\x02\x01\x01";
    const BASIC_CONSTRAINTS_CA: &[u8] =
        b"\xa3\x13\x30\x11\x30\x0f\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x05\x30\x03\x01\x01\xff";

    let provider = rustls::crypto::ring::default_provider();
    let mut seed = [0; 32];
    provider.secure_random.fill(&mut seed).unwrap();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from([PKCS8_ED25519_SEED_HEADER, &seed].concat()));
    let key = provider.key_provider.load_private_key(private_key).unwrap();
    let spki = key.public_key().unwrap();

    let common_name = der(0x0c, b"Culprit test CA");
    let name = der_sequence(&[&der(0x31, &der_sequence(&[b"\x06\x03\x55\x04\x03", &common_name]))]);
    let validity = der_sequence(&[&der(0x17, b"000101000000Z"), &der(0x17, b"491231235959Z")]);
    let signed =
        der_sequence(&[VERSION_3, SERIAL, ED25519, &name, &validity, &name, spki.as_ref(), BASIC_CONSTRAINTS_CA]);
    let signature = key.choose_scheme(&[SignatureScheme::ED25519]).unwrap().sign(&signed).unwrap();
    let signature = der(0x03, &[&[0], signature.as_slice()].concat());
    pem(&der_sequence(&[&signed, ED25519, &signature]))
}

fn der_sequence(fields: &[&[u8]]) -> Vec<u8> {
    der(0x30, &fields.concat())
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let length = u16::try_from(value.len()).unwrap();
    let [high, low] = length.to_be_bytes();
    let mut encoded = vec![tag];
    match length {
        0..=127 => encoded.push(low),
        128..=255 => encoded.extend([0x81, low]),
        _ => encoded.extend([0x82, high, low]),
    }
    encoded.extend_from_slice(value);
    encoded
}

fn pem(certificate: &[u8]) -> String {
    const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in certificate.chunks(48) {
        for bytes in line.chunks(3) {
            let first = bytes[0];
            let second = bytes.get(1).copied().unwrap_or(0);
            let third = bytes.get(2).copied().unwrap_or(0);
            let digits = [first >> 2, (first & 3) << 4 | second >> 4, (second & 15) << 2 | third >> 6, third & 63];
            for (index, digit) in digits.into_iter().enumerate() {
                pem.push(if index <= bytes.len() { char::from(BASE64[usize::from(digit)]) } else { '=' });
            }
        }
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}
