//! Bind the owner-defined operator and thread point to its authenticated host activity capture.
use super::{CollectionDescription, NativeReadContext, SnapshotDataset};
use crate::telemetry::{
    ActivityRequestFocus, CurrentRequestWorkProfile, SnapshotCaptureHeader, SourceObservation, SourceReadQuestion,
    focused_request_original_scope_matches,
};
use culprit_model::i18n::ReportText;
use culprit_model::{ActivityKey, NativeIdentity};
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::DiagnosticEvidenceRef;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_mssql::request_work::execution_profile::{
    CurrentExecutionProfileEvidence, ExecutionInputRows, ExecutionInputRowsUnavailable, ExecutionProfileAvailability,
    ExecutionProfileNodeEvidence, ExecutionProfileThreadEvidence, ExecutionTaskContext, ExecutionTaskWaitKind,
    ExecutionThreadRange, MAX_EXECUTION_PROFILE_PREDICATE_BYTES, MAX_EXECUTION_PROFILE_ROWS,
    MAX_PRESENTED_EXECUTION_NODES, MssqlExecutionOperator, MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable,
    MssqlExecutionProfiles, MssqlExecutionProfilesUnavailable, MssqlExecutionRelationalInputs,
    MssqlOperatorThreadCounters, MssqlOperatorThreadProfile, MssqlParallelExchangeWait, MssqlSelectedWorkerPoint,
    OutputRowsSoFar, ParallelOperatorContext, ParallelOperatorContextGap, ParallelOperatorObservation,
};
pub type MssqlCurrentExecutionProfilePoint =
    culprit_mssql::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<ActivityRequestFocus>;

impl culprit_mssql::request_work::execution_profile::ExecutionFocus for ActivityRequestFocus {
    fn actor(&self) -> &ActivityKey {
        &self.original.key
    }

    fn parent(&self) -> &DiagnosticEvidenceRef {
        &self.parent
    }

    fn statement_identity(&self) -> &NativeIdentity {
        &self.statement_identity
    }

    fn fits_original_source(&self, context: &NativeReadContext) -> bool {
        CurrentRequestWorkProfile::MssqlRequest.accepts_focus(self)
            && focused_request_original_scope_matches(self, context)
    }
}

impl culprit_mssql::request_work::execution_profile::ExecutionFocusRedaction for ActivityRequestFocus {
    fn redact_original(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        self.original.redact_for_grammar(grammar);
    }
}

pub fn execution_profile_fits_source(
    point: &MssqlCurrentExecutionProfilePoint,
    source: &CollectionDescription,
) -> bool {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(header)),
        scope: Some(_),
    } = &source.observation
    else {
        return false;
    };
    point.is_valid()
        && source.observation.source_read_question()
            == Some(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile))
        && header.execution.as_ref() == &point.context
        && source.target == point.context.target
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CurrentExecutionProfile)
        && snapshot.records == 1
        && source.source == crate::source_id::CURRENT_EXECUTION_PROFILE
}

/// Shared source-free report used by the persisted answer, developer fields and ordinary local consumers.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct CurrentExecutionProfileReport {
    pub context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    pub evidence: CurrentExecutionProfileEvidence,
    /// Exact operator work and independently checked task state; never an exclusive active-operator verdict.
    pub parallel_context: ParallelOperatorContext,
    pub summary: String,
    pub mechanisms: Vec<String>,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}

#[cfg(test)]
mod output_rows;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod tests;
