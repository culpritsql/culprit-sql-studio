//! Whole native intervals and their coverage travel unchanged through replay and comparison.
use crate::{DiagnosticCaptureRef, PublishedResourceWindow};
use culprit_model::{
    derived_diagnosis::{CollectedQueryInput, CollectedQueryPopulation},
    time::TelemetryInterval,
};
use serde::Serialize;
use ts_rs::TS;

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedWindowInput {
    pub original: DiagnosticCaptureRef,
    pub interval: TelemetryInterval,
    pub runtime_rows: Option<u32>,
    pub wait_rows: Option<u32>,
    pub read_complete: bool,
    /// Original cohort, outcome, replica and fragment keys remain attached to their own capture.
    pub queries: Vec<CollectedQueryInput>,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectedWindowGap {
    NoNativeIntervals,
    UnqualifiedScope {
        original: DiagnosticCaptureRef,
    },
    UnknownPopulation {
        original: DiagnosticCaptureRef,
    },
    IncompleteOriginal {
        original: DiagnosticCaptureRef,
    },
    AmbiguousRevision {
        originals: Vec<DiagnosticCaptureRef>,
    },
    OverlappingIntervals {
        originals: Vec<DiagnosticCaptureRef>,
    },
    SectionDoesNotCoverWindow {
        analysis_id: String,
        scope_id: String,
        population: CollectedQueryPopulation,
        window: PublishedResourceWindow,
    },
    NativeBoundaryExpanded {
        original: DiagnosticCaptureRef,
    },
    ConflictingDefinition {
        originals: Vec<DiagnosticCaptureRef>,
    },
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedWindowSupersession {
    pub previous: DiagnosticCaptureRef,
    pub selected: DiagnosticCaptureRef,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectedComparisonGap {
    TooFewIntervals,
    UnqualifiedScope,
    UnknownPopulation,
    IncompleteOriginal,
    IncompleteQueryProjection,
    MissingRuntimeDenominator,
    NativeBoundarySelected { requested: culprit_model::changes::Period, selected: culprit_model::changes::Period },
    QueryMissingFromPeriod { query_id: String },
    PlanMixUnestablished { query_id: String },
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedWindowComparison<Identity> {
    pub rules_version: String,
    pub baseline_inputs: Vec<DiagnosticCaptureRef>,
    pub recent_inputs: Vec<DiagnosticCaptureRef>,
    pub changes: Option<culprit_model::changes::Changes<Identity>>,
    pub gaps: Vec<CollectedComparisonGap>,
}

impl CollectedComparisonGap {
    pub fn explanation(&self) -> String {
        match self {
            Self::TooFewIntervals => culprit_model::t!("window.comparison.too_few"),
            Self::UnqualifiedScope => culprit_model::t!("window.comparison.scope"),
            Self::UnknownPopulation => culprit_model::t!("window.comparison.population"),
            Self::IncompleteOriginal => culprit_model::t!("window.comparison.original"),
            Self::IncompleteQueryProjection => culprit_model::t!("window.comparison.projection"),
            Self::MissingRuntimeDenominator => culprit_model::t!("window.comparison.denominator"),
            Self::NativeBoundarySelected { .. } => culprit_model::t!("window.comparison.boundary"),
            Self::QueryMissingFromPeriod { .. } => culprit_model::t!("window.comparison.unobserved_query"),
            Self::PlanMixUnestablished { .. } => culprit_model::t!("window.comparison.plan_mix"),
        }
    }
}

impl CollectedWindowGap {
    pub fn explanation(&self) -> String {
        match self {
            Self::NoNativeIntervals => culprit_model::t!("window.reader.no_intervals"),
            Self::UnqualifiedScope { .. } => culprit_model::t!("window.reader.scope"),
            Self::UnknownPopulation { .. } => culprit_model::t!("window.reader.population"),
            Self::IncompleteOriginal { .. } => culprit_model::t!("window.reader.incomplete_original"),
            Self::AmbiguousRevision { .. } => culprit_model::t!("window.reader.revision"),
            Self::OverlappingIntervals { .. } => culprit_model::t!("window.reader.overlap"),
            Self::SectionDoesNotCoverWindow { .. } => culprit_model::t!("window.reader.coverage"),
            Self::NativeBoundaryExpanded { .. } => culprit_model::t!("window.reader.boundary"),
            Self::ConflictingDefinition { .. } => culprit_model::t!("window.reader.definition"),
        }
    }
}
