//! Bind the owner-defined operator and thread point to its authenticated host activity capture.
use super::{CollectionDescription, NativeReadContext, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityRequestFocus, CurrentRequestWorkProfile, SnapshotCaptureHeader, SourceObservation, SourceReadQuestion,
    focused_request_original_scope_matches,
};
use culprit_model::{ActivityKey, NativeIdentity};
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::DiagnosticEvidenceRef;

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
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentExecutionProfile))
        && snapshot.records == 1
        && source.source == crate::source_id::CURRENT_EXECUTION_PROFILE
}

#[cfg(test)]
mod output_rows;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod tests;
