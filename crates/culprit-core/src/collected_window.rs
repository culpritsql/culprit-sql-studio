//! Selected native windows retain independent source/population/generation and each original measurement.
//! A joined section is a derived workload, never a manufactured native capture or current action authority.
#[cfg(test)]
export_bindings!(CollectedWindowSection, CollectedQueryWindowAnalysis, CollectedWindowComparison,);

use crate::collected_analysis::CollectedQueryAnalysisResult;
use culprit_model::derived_diagnosis::{CollectedQueryPopulation, DerivedContextIssue};
use culprit_protocol::{
    CollectedComparisonGap, CollectedWindowGap, CollectedWindowInput, CollectedWindowSupersession,
    DiagnosticCaptureRef, PublishedResourceWindow, derived_diagnosis::DerivedInputReference,
};
use serde::Serialize;
use ts_rs::TS;

pub const MAX_COLLECTED_WINDOW_ROWS: usize = 100_000;
pub const MAX_COLLECTED_WINDOW_INPUT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
pub struct CollectedWindowSection {
    pub analysis_id: String,
    pub scope_id: String,
    /// Original namespace/member generation is known. This grants no current/native read authority.
    pub native_scope_qualified: bool,
    pub population: CollectedQueryPopulation,
    /// Whole native intervals; an edge is never prorated to the requested time.
    pub observed: PublishedResourceWindow,
    pub inputs: Vec<CollectedWindowInput>,
    pub catalog_inputs: Vec<DerivedInputReference>,
    pub context_issues: Vec<DerivedContextIssue>,
    pub analysis: CollectedQueryAnalysisResult,
    /// Whole, compatible native periods use the same original statistics and existing change rules.
    pub comparison: CollectedWindowComparison,
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
pub struct CollectedQueryWindowAnalysis {
    pub rules_version: String,
    pub requested: PublishedResourceWindow,
    /// No joint total across sections. Each carries its own compatible source/native execution population.
    pub sections: Vec<CollectedWindowSection>,
    pub superseded: Vec<CollectedWindowSupersession>,
    pub gaps: Vec<CollectedWindowGap>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
pub struct CollectedWindowComparison {
    pub rules_version: String,
    pub baseline_inputs: Vec<DiagnosticCaptureRef>,
    pub recent_inputs: Vec<DiagnosticCaptureRef>,
    pub changes: Option<crate::Changes>,
    pub gaps: Vec<CollectedComparisonGap>,
}
