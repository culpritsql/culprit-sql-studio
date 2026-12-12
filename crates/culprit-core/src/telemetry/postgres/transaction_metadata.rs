//! Original native transaction metadata keeps cache state, shared counters and retention sources independent.
use crate::telemetry::PostgresQuestion;
use crate::telemetry::{
    ActivityObservation, CollectionDescription, PostgresDataset, SessionNativeContext, SnapshotCaptureHeader,
    SnapshotDataset, SourceObservation, SourceReadQuestion,
};
use culprit_model::ActivityScopeBasis;
pub use culprit_postgres_knowledge::transaction_metadata::report::TransactionMetadataReport;
use culprit_postgres_knowledge::transaction_metadata::{ActorWitness, TransactionActor};
use culprit_protocol::SourcePartition;

pub use culprit_postgres_knowledge::retention::MAX_TRANSACTION_METADATA_RETAINERS;
pub use culprit_postgres_knowledge::transaction_metadata::{
    MAX_TRANSACTION_METADATA_BACKENDS, POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruChange, PostgresSlruChangeGap,
    PostgresSlruCounterChange, PostgresSlruCounters, PostgresSlruKind, TransactionMetadataWait,
};

pub type PostgresSubtransactionCache =
    culprit_postgres_knowledge::transaction_metadata::PostgresSubtransactionCache<ActivityObservation>;
pub type PostgresTransactionMetadata =
    culprit_postgres_knowledge::transaction_metadata::PostgresTransactionMetadata<ActivityObservation>;

impl TransactionActor for ActivityObservation {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>> {
        let native = match self.session_context.as_deref()?.native.as_deref()? {
            SessionNativeContext::Postgres(native) => native,
            _ => return None,
        };
        (self.is_valid()
            && self.has_session_generation_authority_for_profile(crate::engines::native_policy::postgres())
            && matches!(self.scope, ActivityScopeBasis::SessionDatabase | ActivityScopeBasis::RequestDatabase))
        .then_some(ActorWitness {
            key: &self.key,
            database_oid: native.database_oid.as_deref(),
            backend_type: native.backend_type.as_deref(),
            idle: self.idle,
            statement_available: self.statement.is_available(),
        })
    }

    fn transaction_database_matches(&self, database: &str) -> bool {
        self.database_context_is_consistent(database)
    }
}

pub fn transaction_metadata_fits_source(point: &PostgresTransactionMetadata, source: &CollectionDescription) -> bool {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(header)),
        scope: Some(_),
    } = &source.observation
    else {
        return false;
    };
    let execution = &header.execution;
    source.observation.source_read_question()
        == Some(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
        && snapshot.dataset == SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata)
        && execution.target == source.target
        && source.partition == SourcePartition::Target
        && point.matches_execution(execution)
        && snapshot
            .coverage_state()
            .is_ok_and(|state| state != crate::SourceState::Collected || point.observation_is_complete())
}

pub(crate) fn redact_transaction_metadata(
    point: &mut PostgresTransactionMetadata,
    grammar: &crate::dialect::GrammarProfile,
) {
    for row in &mut point.caches {
        row.actor.redact_for_grammar(grammar);
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[cfg(test)]
#[path = "transaction_metadata/xmin_tests.rs"]
mod xmin_tests;
