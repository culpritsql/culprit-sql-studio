//! A focused native closure preserves its original binding separately from the point's evidence.
use culprit_model::{i18n::ReportText, reports::blocking_explanations::OutputBlockingExplanation};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Same-point native blocking/output explanation, separate from resource modes, acquiring SQL and current actions.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OutputBlockingReport<Relation> {
    pub evidence: crate::blocking::output::OutputBlockingEvidence<Relation>,
    pub summary: String,
    pub explanations: Vec<OutputBlockingExplanation>,
    pub limitations: Vec<ReportText>,
}
