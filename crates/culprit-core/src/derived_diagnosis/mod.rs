//! Culprit synthesis is derived evidence, never a native DMV population or authority for fresh actions.
use crate::telemetry::*;
use crate::{AnalysisOrigin, ChangeEvent, ComponentVersion, Finding, IncidentHistoryEntry, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
mod description;
mod evaluation;
mod records;
mod redaction;
mod validation;
use culprit_model::derived_diagnosis::valid_derived_label as label;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::derived_diagnosis::{
    DerivedAttributionStatus, DerivedCatalogProvenance, DerivedCatalogTime, DerivedCausalRole, DerivedCausalRoleKind,
    DerivedCheckEvaluation, DerivedContextIssue, DerivedDiagnosisCounts, DerivedDisplayContext, DerivedGuidance,
    DerivedInputRole, DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap,
};
pub use culprit_protocol::IncidentDatabaseSelector;
pub use culprit_protocol::MAX_DERIVED_OUTPUT_BYTES;
pub use culprit_protocol::MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES;
use culprit_protocol::derived_diagnosis::valid_derived_utc as utc;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_protocol::derived_diagnosis::{
    DERIVED_DIAGNOSIS_SOURCE, DerivedCause, DerivedChangeEvaluation, DerivedInputReference, DerivedQuery,
    MAX_DERIVED_CHECK_STATES, MAX_DERIVED_EVALUATION_BYTES, MAX_DERIVED_QUERIES, MAX_DERIVED_RECORD_BYTES,
    MAX_DERIVED_REFERENCES, MAX_DERIVED_ROWS, MAX_DERIVED_SQL_BYTES,
};
pub use description::DerivedDiagnosisDescription;
pub use evaluation::{DerivedFindingAssessment, DerivedFindingEvaluations, DerivedFindingScope};
pub use records::{
    DerivedCaller, DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident, DerivedIncidentMessages,
    DerivedIncidentQuery, DerivedQueryIdentity,
};
fn invalid() -> crate::Error {
    DeliveryProblem::InvalidContract.error()
}
#[cfg(test)]
pub(crate) mod tests;
