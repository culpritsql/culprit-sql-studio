//! Explanations of retained native failures. These observations do not establish a current database
//! opportunity, an exact incident count or a query that owns the exhausted resource.

use crate::telemetry::{CollectionDescription, DiagnosticInputQualification, diagnostic_original_input_qualification};
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct RetainedFailureReport {
    pub incident_input: DiagnosticInputQualification,
    pub incident_input_explanation: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<ReportText>,
    pub title: ReportText,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    /// One explanation per native row. Equal native observations retain distinct capture-local positions.
    pub entries: Vec<RetainedFailureExplanation>,
}

use culprit_model::sections::RetainedFailureExplanation;

impl RetainedFailureReport {
    /// The authenticated original header qualifies incident grouping only; raw failure evidence remains independent.
    pub fn qualify_incident_input(&mut self, source: &CollectionDescription) {
        self.incident_input = diagnostic_original_input_qualification(Some(source));
        self.incident_input_explanation = self.incident_input.explanation();
    }
}
