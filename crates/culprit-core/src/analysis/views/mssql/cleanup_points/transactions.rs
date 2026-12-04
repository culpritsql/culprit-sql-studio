use super::*;
use crate::CleanupMechanism;
use culprit_mssql::cleanup::{self, TransactionMechanism, TransactionReading};

pub(super) fn explain(row: &crate::Observation, horizon: &MssqlCleanupHorizon) -> CleanupExplanation {
    let confirmed = horizon.oldest_confirmed.as_deref().map(reading);
    let versioning = horizon.oldest_unattributed_versioning.as_deref().map(reading);
    let words = cleanup::transactions(confirmed.as_ref(), versioning.as_ref());
    CleanupExplanation {
        reference: native_reference(row),
        mechanisms: words
            .mechanisms
            .into_iter()
            .map(|mechanism| match mechanism {
                TransactionMechanism::ConfirmedDatabaseTransaction => CleanupMechanism::ConfirmedDatabaseTransaction,
                TransactionMechanism::UnattributedVersioning => CleanupMechanism::UnattributedVersioning,
            })
            .collect(),
        title: words.title,
        explanation: words.explanation,
        metrics: words.metrics,
        investigation: words.investigation,
        verify: words.verify,
    }
}

fn reading(point: &crate::telemetry::MssqlCleanupTransaction) -> TransactionReading<'_> {
    TransactionReading {
        snapshot_isolation: point.snapshot_isolation,
        row_version_participant: point.row_version_participant,
        session_id: Some(point.session.id.as_str()),
        session_generation: Some(point.session.generation.as_str()),
        transaction_id: Some(point.transaction.id.as_str()),
        transaction_generation: Some(point.transaction.generation.as_str()),
        observed_time_without_offset: Some(point.observed_time_without_offset.as_str()),
        age_seconds: point.age_seconds.as_deref(),
        log_record_count: point.log_record_count.as_deref(),
        log_bytes_used: point.log_bytes_used.as_deref(),
        begin_lsn: point.begin_lsn.as_deref(),
        transaction_sequence_number: point.transaction_sequence_number.as_deref(),
        versioning_age_seconds: point.versioning_age_seconds.as_deref(),
    }
}
