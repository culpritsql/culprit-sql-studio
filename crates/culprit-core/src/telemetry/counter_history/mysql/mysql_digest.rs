//! Compare work per execution within one native digest lifetime across two adjacent windows.
use super::*;
mod frame;
pub use frame::MysqlDigestFrame;

pub(in crate::telemetry) use culprit_mysql_knowledge::digest_history::MYSQL_DIGEST_CAPTURE;
use culprit_mysql_knowledge::digest_history::digest_birth;
pub use culprit_mysql_knowledge::digest_history::{MYSQL_DIGEST_SOURCE, MysqlDigestReading, MysqlDigestRegression};

pub(in crate::telemetry::counter_history) fn is_capture(source: &CollectionDescription) -> bool {
    source.target.engine() == crate::engine_ids::MYSQL
        && source.target.database().is_some()
        && source.source == MYSQL_DIGEST_CAPTURE
        && matches!(
            &source.observation,
            SourceObservation::Snapshot {
                header: None | Some(SnapshotCaptureHeader::Acquisition { .. }),
                scope: None,
                ..
            }
        )
        && source
            .observation
            .snapshot()
            .is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::StatementCounters && snapshot.is_valid())
}

pub(in crate::telemetry::counter_history) fn matches_after(
    regression: &MysqlDigestRegression,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> bool {
    frame::read(source, &DiagnosticOriginalRow { reference: &regression.end.reference, record })
        .is_some_and(|(digest, point)| digest == &regression.digest && point == regression.end)
}
