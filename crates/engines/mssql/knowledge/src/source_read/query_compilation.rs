//! Compilation context for a retained Query Store query is neither a regression nor a TVP verdict.
//! The present observation is independent of the failed historical execution population.
use super::prerequisite::MssqlPrerequisite;
use crate::{
    query_store::{
        RuntimeMeasurement,
        compilation::{
            MssqlQueryCompilation,
            baseline::{CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS},
        },
        failure::{self, QueryHistoryFailure},
        identity::same_query_incarnation,
    },
    read_sources::query_store::QUERY_COMPILATION,
};
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, ObservationBounds, Result, SourceState, TelemetryInterval,
    ids::valid_evidence_key as valid_key, locate_error, runtime_measurement::StatementReferences,
};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext,
    NativeRecordIdentity,
};
use culprit_protocol::{query_definitions::StatementReferencesExt, source_read::SnapshotReceipts};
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
    pub fn matches_prerequisite<Row>(&self, proof: &MssqlPrerequisite<Row>) -> bool {
        proof.result_query().is_some_and(|query| same_query_incarnation(query, &self.query))
    }

    /// Preserve the failed execution's references and compilation clock, even when a newer row
    /// uses another spelling of the same instant or identifies a different query incarnation.
    pub fn from_runtime(
        read: SnapshotReceipts,
        source: &str,
        interval: &TelemetryInterval,
        runtime: &RuntimeMeasurement,
        selection: QueryCompilationSelection,
    ) -> Result<Self> {
        let invalid = || locate_error!(CollectionStop::InvalidPage.error());
        let failure =
            failure::from_runtime(&read.basis_context.target.engine(), source, runtime).ok_or_else(invalid)?;
        let plan = runtime.key.references.plan_identity().ok_or_else(invalid)?;
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            original_interval: interval.clone(),
            original_references: runtime.key.references.clone(),
            query: plan.query.clone(),
            plan,
            cohort: failure.cohort.clone(),
            execution_type: failure.execution_type,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            selection,
            unresolved: QueryCompilationGap::ALL.to_vec(),
        };
        answer.is_valid().then_some(answer).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        let scope = LocalResourceReadScope::from_context(&self.result_context);
        self.result.follows_native_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && self.matches_runtime_population()
            && scope.is_ok_and(|scope| scope.matches_original_context(&self.basis_context))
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

    /// Reopen the result independently of the failed execution. A present native
    /// query proves its own identity and measurements, even with missing siblings.
    pub fn verify_selection<'a>(
        &self,
        records: u32,
        read_complete: bool,
        candidates: impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<()> {
        let selected = QueryCompilationSelection::from_candidates(&self.query, &self.result, records, candidates)?;
        if !read_complete && selected == QueryCompilationSelection::NotObserved {
            return Ok(());
        }
        if selected != self.selection {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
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
        candidates: impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<Self> {
        if !capture.is_valid() || records as usize > MAX_QUERY_COMPILATION_OBSERVATIONS {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let expected = MssqlQueryCompilation::identity_key(original)?;
        let mut keys = BTreeSet::new();
        let mut previous = None;
        let mut selection = Self::NotObserved;
        for candidate in candidates {
            let (reference, native) = candidate?;
            if !reference.native_key.is_operational_from(QUERY_COMPILATION.id) {
                let refused = CollectionStop::InvalidPage.error();
                return Err(locate_error!(refused, "source_read.query_compilation.row_of_another_source"));
            }
            let counters = CompilationCounterPoint::from_compilation(&native.key()?, native);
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
        && receipt.belongs_to(capture)
        && counters.is_valid()
        && matches!(&receipt.native_key, NativeRecordIdentity::Operational { source, key }
            if source == QUERY_COMPILATION.id && key == &counters.observation_key)
}
