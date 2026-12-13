//! Explanations of retained native failures. These observations do not establish a current database
//! opportunity, an exact incident count or a query that owns the exhausted resource.

use crate::DiagnosticInputQualification;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub struct RetainedFailureReport<Source> {
    pub incident_input: DiagnosticInputQualification<Source>,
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

impl<Source> RetainedFailureReport<Source> {
    pub fn new(
        incident_input: DiagnosticInputQualification<Source>,
        source: Option<&culprit_model::SourceOutcome>,
        title: ReportText,
        summary: String,
        limitations: Vec<ReportText>,
        entries: Vec<RetainedFailureExplanation>,
    ) -> Self {
        Self {
            incident_input_explanation: incident_input.explanation(),
            incident_input,
            source_state: source.map(|source| source.state),
            source_reason: source.and_then(culprit_model::SourceOutcome::report_reason),
            title,
            summary,
            limitations,
            entries,
        }
    }

    /// The authenticated original header qualifies incident grouping only; raw failure evidence remains independent.
    pub fn qualify_incident_input(&mut self, qualification: DiagnosticInputQualification<Source>) {
        self.incident_input = qualification;
        self.incident_input_explanation = self.incident_input.explanation();
    }
}
