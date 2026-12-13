//! Original native transaction metadata keeps cache state, shared counters and retention sources independent.
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityObservation, CollectionDescription, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    SourceReadQuestion,
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::SourcePartition;

pub type PostgresSubtransactionCache =
    culprit_postgres_knowledge::transaction_metadata::PostgresSubtransactionCache<ActivityObservation>;
pub type PostgresTransactionMetadata =
    culprit_postgres_knowledge::transaction_metadata::PostgresTransactionMetadata<ActivityObservation>;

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
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata))
        && execution.target == source.target
        && source.partition == SourcePartition::Target
        && point.matches_execution(execution)
        && snapshot.coverage_state().is_ok_and(|state| {
            state != culprit_model::coverage::SourceState::Collected || point.observation_is_complete()
        })
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[cfg(test)]
#[path = "transaction_metadata/xmin_tests.rs"]
mod xmin_tests;
