//! Whole native intervals and their coverage travel unchanged through replay and comparison.
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, PublishedResourceWindow,
    collected_analysis::CollectedQueryAnalysisResult, derived_diagnosis::DerivedInputReference,
};
use culprit_model::{
    derived_diagnosis::{CollectedQueryInput, CollectedQueryPopulation, DerivedContextIssue},
    time::TelemetryInterval,
};
use serde::Serialize;
use std::collections::BTreeMap;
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
    PopulationMissingFromWindow,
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

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedWindowSection<Workload, Finding, Identity> {
    pub engine: culprit_model::EngineId,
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
    /// Definition ID to the verified original row for a measured plan variant. Large windows
    /// can open these individually through the artifact reader without embedding every tree.
    pub plan_references: BTreeMap<String, DiagnosticEvidenceRef>,
    pub analysis: CollectedQueryAnalysisResult<Workload, Finding>,
    /// Whole, compatible native periods use the same original statistics and existing change rules.
    pub comparison: CollectedWindowComparison<Identity>,
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedQueryWindowAnalysis<Workload, Finding, Identity> {
    pub rules_version: String,
    pub requested: PublishedResourceWindow,
    /// No joint total across sections. Each carries its own compatible source/native execution population.
    pub sections: Vec<CollectedWindowSection<Workload, Finding, Identity>>,
    pub superseded: Vec<CollectedWindowSupersession>,
    pub gaps: Vec<CollectedWindowGap>,
}

impl<P, C, V, W, F, I> CollectedQueryWindowAnalysis<culprit_model::workload::Workload<P, C, V, W>, F, I> {
    /// Once ranking and comparison are complete, a large response can leave the
    /// parsed tree at its source. Preserve every variant and every measurement.
    pub fn defer_referenced_plans(&mut self) {
        for section in &mut self.sections {
            let Some(workload) = &mut section.analysis.workload else { continue };
            for query in &mut workload.queries {
                if query.plan_id.as_ref().is_some_and(|id| section.plan_references.contains_key(id)) {
                    query.plan = None;
                }
            }
        }
    }
}

impl CollectedComparisonGap {
    pub fn explanation(&self) -> String {
        match self {
            Self::PopulationMissingFromWindow => culprit_model::t!("window.comparison.population_missing"),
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
