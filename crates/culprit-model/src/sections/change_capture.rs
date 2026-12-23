//! Portable change history entries and their bounded display fields.
use crate::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ChangeCaptureEntryKind {
    ScanSession,
    Aggregate,
    Error,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ChangeCaptureField {
    pub key: String,
    pub label: String,
    pub value: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ChangeCaptureEntry {
    pub source: String,
    pub observation_key: String,
    pub kind: ChangeCaptureEntryKind,
    pub observed_at: String,
    #[ts(as = "String")]
    pub title: ReportText,
    #[ts(as = "String")]
    pub explanation: ReportText,
    pub fields: Vec<ChangeCaptureField>,
    #[ts(as = "String")]
    pub investigation: ReportText,
    #[ts(as = "String")]
    pub verify: ReportText,
}

/// A bounded row for display. Native source and observation keys stay on the original.
#[derive(Serialize)]
pub struct PresentedChangeCaptureEntry<'a> {
    /// The caller can publish an opaque reference without exposing the original observation key.
    #[serde(skip)]
    pub observation_key: &'a str,
    pub title: &'a ReportText,
    pub explanation: &'a ReportText,
    pub kind: ChangeCaptureEntryKind,
    pub observed_at: &'a str,
    pub fields_available: usize,
    pub fields: &'a [ChangeCaptureField],
    pub investigation: &'a ReportText,
    pub verify: &'a ReportText,
}

impl ChangeCaptureEntry {
    pub fn presented(&self, field_limit: usize) -> PresentedChangeCaptureEntry<'_> {
        PresentedChangeCaptureEntry {
            observation_key: &self.observation_key,
            title: &self.title,
            explanation: &self.explanation,
            kind: self.kind,
            observed_at: &self.observed_at,
            fields_available: self.fields.len(),
            fields: &self.fields[..self.fields.len().min(field_limit)],
            investigation: &self.investigation,
            verify: &self.verify,
        }
    }
}
