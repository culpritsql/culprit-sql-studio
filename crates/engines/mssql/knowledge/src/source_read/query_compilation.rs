//! Compilation context for a retained Query Store query is neither a regression nor a TVP verdict.
//! The present observation is independent of the failed historical execution population.
use crate::{
    query_store::{
        compilation::{
            MssqlQueryCompilation,
            baseline::{CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS},
        },
        failure::QueryHistoryFailure,
    },
    read_sources::query_store::QUERY_COMPILATION,
};
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, ObservationBounds, Result, SourceState, TelemetryInterval,
    ids::valid_evidence_key as valid_key, locate_error, runtime_measurement::StatementReferences,
};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    NativeSourceReadScope,
};
mod report;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum QueryCompilationGap {
    ActualExecutionPlan,
    RuntimeInputs,
    ComparableExecutionWork,
    BlockingAndGrantDemand,
    StatisticsAndForcingContext,
}
impl QueryCompilationGap {
    pub const ALL: &'static [Self] = &[
        Self::ActualExecutionPlan,
        Self::RuntimeInputs,
        Self::ComparableExecutionWork,
        Self::BlockingAndGrantDemand,
        Self::StatisticsAndForcingContext,
    ];
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum QueryCompilationSelection {
    Observed {
        observation: Box<DiagnosticEvidenceRef>,
        counters: Box<CompilationCounterPoint>,
    },
    /// The bounded retained roster supplied no row for this native query number. It proves no eviction/recovery.
    NotObserved,
    /// A row reused the native query number with another complete incarnation. It cannot replace the original.
    IncarnationChanged,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct QueryCompilationAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub original_interval: TelemetryInterval,
    /// These remain the original Query Store references, never a current cache-handle or statement-text join.
    pub original_references: StatementReferences,
    pub query: NativeQueryIdentity,
    pub plan: NativePlanIdentity,
    pub cohort: NativeIdentity,
    pub execution_type: u8,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub selection: QueryCompilationSelection,
    pub unresolved: Vec<QueryCompilationGap>,
}
impl QueryCompilationAnswer {
    pub fn is_valid(&self) -> bool {
        let scope = NativeSourceReadScope::from_context(&self.result_context);
        self.basis.is_valid()
            && self.matches_runtime_population()
            && self.result.is_valid()
            && self.result.capture != self.basis.capture
            && scope.is_ok_and(|scope| scope.matches_context(&self.basis_context))
            && self.result_context.target.engine() == crate::ID
            && ObservationBounds::new(&self.basis_context.observed_until, &self.result_context.observed_from).is_some()
            && valid_key(&self.original_interval.native_id)
            && ObservationBounds::new(&self.original_interval.from, &self.original_interval.until).is_some()
            && self.unresolved == QueryCompilationGap::ALL
            && match &self.selection {
                QueryCompilationSelection::Observed { observation, counters } => {
                    matches_receipt(observation, &self.result, counters)
                        && MssqlQueryCompilation::identity_key(&self.query)
                            .is_ok_and(|key| key == counters.observation_key)
                        && matches!(self.source_state, SourceState::Collected | SourceState::Partial)
                }
                QueryCompilationSelection::NotObserved => true,
                QueryCompilationSelection::IncarnationChanged => {
                    matches!(self.source_state, SourceState::Collected | SourceState::Partial)
                }
            }
    }

    fn matches_runtime_population(&self) -> bool {
        let NativeRecordIdentity::Runtime(native) = &self.basis.native_key else { return false };
        let (Some(query), Some(plan)) = (&self.original_references.query, &self.original_references.plan) else {
            return false;
        };
        let failure = QueryHistoryFailure {
            execution_type: self.execution_type,
            query: &query.native,
            plan: &plan.native,
            cohort: &self.cohort,
        };
        self.original_references.is_valid()
            && self.original_references.is_resolved()
            && self.plan.query == self.query
            && query.native == self.query.native()
            && plan.native == self.plan.native()
            && failure.is_valid()
            && failure.matches_record(native)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let selected = match &self.selection {
            QueryCompilationSelection::Observed { observation, .. } => Some(observation.as_ref()),
            _ => None,
        };
        std::iter::once(&self.basis).chain(selected)
    }
}

impl QueryCompilationSelection {
    /// Select only the original incarnation. The caller authenticates the full capture before
    /// retaining candidates. Their ordinals refer to that original roster, including skipped rows.
    pub fn from_candidates<'a>(
        original: &NativeQueryIdentity,
        capture: &DiagnosticCaptureRef,
        records: u32,
        candidates: impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, CompilationCounterPoint)>>,
    ) -> Result<Self> {
        if !capture.is_valid() || records as usize > MAX_QUERY_COMPILATION_OBSERVATIONS {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let expected = MssqlQueryCompilation::identity_key(original)?;
        let mut keys = BTreeSet::new();
        let mut previous = None;
        let mut selection = Self::NotObserved;
        for candidate in candidates {
            let (reference, counters) = candidate?;
            if !matches_receipt(reference, capture, &counters)
                || reference.row_ordinal >= records
                || previous.is_some_and(|ordinal| reference.row_ordinal <= ordinal)
                || !keys.insert(counters.identity.query_id.clone())
            {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            previous = Some(reference.row_ordinal);
            if counters.identity.query_id == original.query_id {
                selection = if counters.observation_key == expected {
                    Self::Observed { observation: Box::new(reference.clone()), counters: Box::new(counters) }
                } else {
                    Self::IncarnationChanged
                };
            }
        }
        Ok(selection)
    }
}

fn matches_receipt(
    receipt: &DiagnosticEvidenceRef,
    capture: &DiagnosticCaptureRef,
    counters: &CompilationCounterPoint,
) -> bool {
    receipt.is_valid()
        && (receipt.row_ordinal as usize) < MAX_QUERY_COMPILATION_OBSERVATIONS
        && receipt.capture_ref() == *capture
        && counters.is_valid()
        && matches!(&receipt.native_key, NativeRecordIdentity::Operational { source, key }
            if source == QUERY_COMPILATION.id && key == &counters.observation_key)
}
