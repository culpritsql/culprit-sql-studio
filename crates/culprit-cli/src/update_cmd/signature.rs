use base64::{Engine as _, prelude::BASE64_STANDARD};
use culprit_model::{
    error::{Error, Result},
    t,
};
use minisign_verify::{PublicKey, Signature};

use super::CHECKSUMS;

pub(super) fn verify_manifest(manifest: &[u8], signature: &[u8], public_key: &str, tag: &str) -> Result<()> {
    let signature = authenticated_signature(manifest, signature, public_key)?;
    let version = tag.strip_prefix('v').unwrap_or(tag);
    if matches_manifest(signature.trusted_comment(), version) { Ok(()) } else { Err(invalid_signature()) }
}

fn authenticated_signature(manifest: &[u8], encoded_signature: &[u8], public_key: &str) -> Result<Signature> {
    let public_key = PublicKey::decode(&decode_tauri(public_key.as_bytes())?).map_err(|_| invalid_signature())?;
    let record = decode_tauri(encoded_signature)?;
    // Minisign checks the trusted header and both signature lines, but ignores the first header and any extra lines.
    if !record.starts_with("untrusted comment: ") || record.lines().count() != 4 {
        return Err(invalid_signature());
    }
    let signature = Signature::decode(&record).map_err(|_| invalid_signature())?;
    public_key.verify(manifest, &signature, false).map_err(|_| invalid_signature())?;
    Ok(signature)
}

fn matches_manifest(trusted_comment: &str, version: &str) -> bool {
    let fields = |prefix| trusted_comment.split('\t').filter_map(move |field| field.strip_prefix(prefix));
    fields("file:").eq([CHECKSUMS]) && fields("version:").eq([version])
}

/// Tauri wraps the entire Minisign text (including its comments) in standard base64.
fn decode_tauri(encoded: &[u8]) -> Result<String> {
    let encoded = encoded.strip_suffix(b"\r\n").or_else(|| encoded.strip_suffix(b"\n")).unwrap_or(encoded);
    let bytes = BASE64_STANDARD.decode(encoded).map_err(|_| invalid_signature())?;
    String::from_utf8(bytes).map_err(|_| invalid_signature())
}

fn invalid_signature() -> Error {
    Error::internal(t!("cli.update.invalid_signature"))
}

#[cfg(test)]
mod tests {
    use culprit_model::t;

    use super::*;

    #[test]
    fn signed_comment_requires_exactly_one_file_and_version() {
        let binding = "file:SHA256SUMS.txt\tversion:1.2.3";
        assert!(matches_manifest(binding, "1.2.3"));
        for extra in ["file:other.txt", "version:1.2.4", "file:SHA256SUMS.txt", "version:1.2.3"] {
            assert!(!matches_manifest(&format!("{binding}\t{extra}"), "1.2.3"));
        }
        assert!(!matches_manifest("file:SHA256SUMS.txt", "1.2.3"));
        assert!(!matches_manifest("version:1.2.3", "1.2.3"));
    }

    #[test]
    fn refuses_a_genuine_signature_made_for_another_filename() {
        // The pinned Tauri signer signed the same manifest bytes as other.txt with a throwaway key.
        let sums = include_bytes!("../../tests/fixtures/update/SHA256SUMS.txt");
        let signature = include_bytes!("../../tests/fixtures/update/other.txt.sig");
        let key = include_str!("../../tests/fixtures/update/other.pub");
        let verified = authenticated_signature(sums, signature, key).unwrap();
        assert!(verified.trusted_comment().ends_with("\tfile:other.txt\tversion:1.2.3"));
        assert_eq!(
            verify_manifest(sums, signature, key, "v1.2.3").unwrap_err().message,
            t!("cli.update.invalid_signature")
        );
    }
}
