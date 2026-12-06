//! Stable native content digest material.
use super::*;

#[derive(Serialize)]
pub(super) struct PayloadBinding<'a> {
    source_utf16_bytes: Option<&'a str>,
    native_sha256: Option<&'a str>,
    representation: Representation<'a>,
}
#[derive(Serialize)]
enum Representation<'a> {
    Available { sha256: &'a str, redaction_version: u32 },
    Unavailable(PayloadUnavailable),
}
impl<'a> From<&'a MssqlCachedPayload> for PayloadBinding<'a> {
    fn from(value: &'a MssqlCachedPayload) -> Self {
        Self {
            source_utf16_bytes: value.source_utf16_bytes.as_deref(),
            native_sha256: value.native_sha256.as_deref(),
            representation: match &value.payload {
                DefinitionPayload::Available { sha256, redaction_version, .. } => {
                    Representation::Available { sha256, redaction_version: *redaction_version }
                }
                DefinitionPayload::Unavailable { reason } => Representation::Unavailable(*reason),
            },
        }
    }
}
