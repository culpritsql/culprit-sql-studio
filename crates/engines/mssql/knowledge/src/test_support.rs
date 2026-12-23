//! Small SQL Server captures for the tests of this package and of those that publish its evidence.
pub mod page_waits;
pub mod request_memory;

use culprit_model::{Digest, plan::DefinitionPayload};

/// Put the statement back as its producer sent it, before its values were hidden.
pub fn restore_raw_statement(payload: &mut DefinitionPayload, raw: &str) {
    let DefinitionPayload::Available { text, sha256, .. } = payload else {
        panic!("fixture requires an available statement")
    };
    assert_ne!(text.as_str(), raw, "fixture must exercise SQL redaction");
    *text = raw.into();
    *sha256 = Digest::sha256(raw.as_bytes());
}
