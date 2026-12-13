//! A cache-selection answer preserves the distinction between an observed input, an empty observation and a replaced incarnation.
use crate::plan_cache::{definitions::MssqlRelationalInputProof, runtime::CachedStatementContext};
use culprit_model::{ObservationBounds, workload::StatementOrigin};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext, NativeRecordIdentity,
    TelemetryStream,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum RelationalInputGap {
    AffectedExecutionPlan,
    RuntimeParameterValues,
    RuntimeInputCardinality,
    ComparableExecutionWork,
    BlockingAndGrantDemand,
    StatisticsAndForcingContext,
}
impl RelationalInputGap {
    pub const ALL: &'static [Self] = &[
        Self::AffectedExecutionPlan,
        Self::RuntimeParameterValues,
        Self::RuntimeInputCardinality,
        Self::ComparableExecutionWork,
        Self::BlockingAndGrantDemand,
        Self::StatisticsAndForcingContext,
    ];
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum RelationalInputSelection {
    Observed {
        observation: Box<DiagnosticEvidenceRef>,
        /// Positive native classifications, independently bound to the retained body and module declaration.
        input_proof: Option<Box<MssqlRelationalInputProof>>,
        retained_plan_available: bool,
    },
    NotObserved,
    IncarnationChanged,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RelationalInputAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub work: DiagnosticEvidenceRef,
    pub current_cache: CachedStatementContext,
    pub cache_observed_from: String,
    pub cache_observed_until: String,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    pub selection: RelationalInputSelection,
    /// These concern the affected original execution, even when another retained execution has measurements.
    pub unresolved: Vec<RelationalInputGap>,
}
impl RelationalInputAnswer {
    pub fn is_valid(&self) -> bool {
        self.basis.is_valid()
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.work.is_valid()
            && matches!(&self.work.native_key, NativeRecordIdentity::Operational { source, .. }
                if source == crate::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id)
            && self.work.capture != self.basis.capture
            && self.result.is_valid()
            && self.result.capture != self.basis.capture
            && self.result.capture != self.work.capture
            && self.current_cache.is_valid()
            && self.current_cache.identity.has_plan_handle()
            && self.current_cache.identity.has_sql_handle()
            && self.current_cache.origin == StatementOrigin::Application
            && LocalResourceReadScope::from_context(&self.result_context)
                .is_ok_and(|scope| scope.matches_original_context(&self.basis_context))
            && self.result_context.target.engine() == crate::ID
            && ObservationBounds::new(&self.basis_context.observed_until, &self.cache_observed_from).is_some()
            && ObservationBounds::new(&self.cache_observed_from, &self.cache_observed_until).is_some()
            && ObservationBounds::new(&self.cache_observed_until, &self.result_context.observed_from).is_some()
            && self.unresolved == RelationalInputGap::ALL
            && match &self.selection {
                RelationalInputSelection::Observed { observation, input_proof, retained_plan_available } => {
                    observation.is_valid()
                        && observation.capture_ref() == self.result
                        && matches!(&observation.native_key, NativeRecordIdentity::ObjectDefinition { .. })
                        && input_proof.as_ref().is_none_or(|proof| proof.is_valid() && *retained_plan_available)
                        && matches!(
                            self.source_state,
                            culprit_model::coverage::SourceState::Collected
                                | culprit_model::coverage::SourceState::Partial
                        )
                }
                RelationalInputSelection::NotObserved => true,
                RelationalInputSelection::IncarnationChanged => {
                    matches!(
                        self.source_state,
                        culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
                    )
                }
            }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let selected = match &self.selection {
            RelationalInputSelection::Observed { observation, .. } => Some(observation.as_ref()),
            _ => None,
        };
        [&self.basis, &self.work].into_iter().chain(selected)
    }
}
