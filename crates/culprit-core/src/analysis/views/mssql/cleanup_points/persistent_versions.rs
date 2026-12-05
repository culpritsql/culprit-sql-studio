use super::*;
use crate::CleanupMechanism;
use culprit_mssql::cleanup::{self, VersionStoreMechanism, VersionStoreReading};

pub(super) fn explain(row: &crate::Observation, store: &MssqlPersistentVersionStore) -> CleanupExplanation {
    let reading = VersionStoreReading {
        pages_skipped_for_secondaries: store.pages_skipped_for_secondaries.as_deref(),
        pages_skipped_for_oldest_active_transaction: store.pages_skipped_for_oldest_active_transaction.as_deref(),
        pages_skipped_for_long_snapshot_scan: store.pages_skipped_for_long_snapshot_scan.as_deref(),
        pages_skipped_for_online_index_rebuild: store.pages_skipped_for_online_index_rebuild.as_deref(),
        pages_skipped_for_oldest_aborted_transaction: store.pages_skipped_for_oldest_aborted_transaction.as_deref(),
        off_row_kibibytes: store.off_row_kibibytes.as_deref(),
        online_index_kibibytes: store.online_index_kibibytes.as_deref(),
        aborted_transactions: store.aborted_transactions.as_deref(),
        oldest_active_transaction_id: store.oldest_active_transaction_id.as_deref(),
        oldest_aborted_transaction_id: store.oldest_aborted_transaction_id.as_deref(),
        minimum_transaction_timestamp: store.minimum_transaction_timestamp.as_deref(),
        online_index_minimum_timestamp: store.online_index_minimum_timestamp.as_deref(),
        secondary_low_water_mark: store.secondary_low_water_mark.as_deref(),
        pages_skipped_for_aborted_transactions: store.pages_skipped_for_aborted_transactions.as_deref(),
        off_row_cleanup_started_without_offset: store.off_row_cleanup.started_without_offset.as_deref(),
        off_row_cleanup_ended_without_offset: store.off_row_cleanup.ended_without_offset.as_deref(),
        aborted_cleanup_started_without_offset: store.aborted_cleanup.started_without_offset.as_deref(),
        aborted_cleanup_ended_without_offset: store.aborted_cleanup.ended_without_offset.as_deref(),
    };
    let words = cleanup::version_store(&reading);
    CleanupExplanation {
        reference: native_reference(row),
        mechanisms: words
            .mechanisms
            .into_iter()
            .map(|mechanism| match mechanism {
                VersionStoreMechanism::SecondaryLowWatermark => CleanupMechanism::SecondaryLowWatermark,
                VersionStoreMechanism::OldestActiveTransaction => CleanupMechanism::OldestActiveTransaction,
                VersionStoreMechanism::LongSnapshotScan => CleanupMechanism::LongSnapshotScan,
                VersionStoreMechanism::OnlineIndexRebuild => CleanupMechanism::OnlineIndexRebuild,
                VersionStoreMechanism::OldestAbortedTransaction => CleanupMechanism::OldestAbortedTransaction,
                VersionStoreMechanism::PersistentVersionStore => CleanupMechanism::PersistentVersionStore,
            })
            .collect(),
        title: words.title,
        explanation: words.explanation,
        metrics: words.metrics,
        investigation: words.investigation,
        verify: words.verify,
    }
}
