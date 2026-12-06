//! Culprit synthesis is derived evidence, never a native DMV population or authority for fresh actions.
use crate::telemetry::*;
use crate::{AnalysisOrigin, ChangeEvent, ComponentVersion, Finding, IncidentHistoryEntry, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
mod comparison;
mod coverage;
mod description;
mod evaluation;
mod inputs;
mod records;
mod redaction;
mod validation;
pub use comparison::DerivedChangeEvaluation;
pub use coverage::{DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap};
pub use culprit_protocol::IncidentDatabaseSelector;
pub use description::{DerivedDiagnosisCounts, DerivedDiagnosisDescription};
pub use evaluation::{
    DerivedCheckEvaluation, DerivedContextIssue, DerivedFindingAssessment, DerivedFindingEvaluations,
    DerivedFindingScope, MAX_DERIVED_CHECK_STATES, MAX_DERIVED_EVALUATION_BYTES,
};
pub use inputs::{DerivedCatalogProvenance, DerivedCatalogTime, DerivedInputReference, DerivedInputRole};
pub use records::{
    DerivedAttributionStatus, DerivedCaller, DerivedCausalRole, DerivedCausalRoleKind, DerivedCause, DerivedChange,
    DerivedDiagnosis, DerivedDisplayContext, DerivedFinding, DerivedGuidance, DerivedIncident, DerivedIncidentQuery,
    DerivedQuery, DerivedQueryIdentity,
};
pub const MAX_DERIVED_REFERENCES: usize = 256;
pub use culprit_protocol::MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES;
pub const MAX_DERIVED_ROWS: usize = 4096;
fn invalid() -> crate::Error {
    DeliveryProblem::InvalidContract.error()
}
fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}
#[cfg(test)]
pub(crate) mod tests;

/// Bounds one redacted analytical row before the canonical destination envelope is added.
pub const MAX_DERIVED_RECORD_BYTES: usize = 256 * 1024;
pub const MAX_DERIVED_SQL_BYTES: usize = 64 * 1024;
pub const MAX_DERIVED_QUERIES: usize = 32;

/// A local synthesis owner, never a native acquisition source.
pub const DERIVED_DIAGNOSIS_SOURCE: &str = "culprit.derived-diagnosis";

fn utc(value: &str) -> bool {
    canonical_time(value).is_ok()
        && chrono::DateTime::parse_from_rfc3339(value).is_ok_and(|time| time.offset().local_minus_utc() == 0)
}

pub use culprit_protocol::MAX_DERIVED_OUTPUT_BYTES;
