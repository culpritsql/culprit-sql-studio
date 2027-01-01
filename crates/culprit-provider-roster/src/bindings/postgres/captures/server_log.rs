//! Bind what a read has of the server's log to the same capture as the one of a log file.
use culprit_core::{Observation, read_adapter::FrozenObservation, source_id::NATIVE_FAILURES, telemetry::*};
use culprit_model::{StateSourceCoverage, coverage::UnreadLog, error::Result, time::SourceContinuity};
use culprit_postgres_knowledge::{facts::PostgresFact, reads::server_log::LogRead};
use culprit_protocol::{CollectionTarget, SourcePartition};

pub fn bind_postgres_server_log(read: LogRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let LogRead { server, epoch, observed_from, observed_until, log } = read;
    let left_out = Some(log.left_out).filter(|left_out| !left_out.is_empty()).map(UnreadLog::Files);
    let coverage = StateSourceCoverage::collected(NATIVE_FAILURES.into(), log.rows.len() as u32);
    let description = CollectionDescription {
        source: log.range.source_id(),
        target: CollectionTarget::Shared(server.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(epoch) },
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription::of_rows(
                SnapshotDataset::NativeFailures,
                [observed_from, observed_until],
                log.rows.len(),
                vec![coverage.with_unread_log(left_out)],
            )?,
            header: Some(SnapshotCaptureHeader::FileFeed(Box::new(log.range))),
            scope: None,
        },
    };
    let record = |(key, failure): (String, _)| {
        TelemetryRecord::Operational(Observation::engine_sample(
            NATIVE_FAILURES,
            key,
            PostgresFact::PostgresLog(failure).into(),
        ))
    };
    FrozenObservation { description, records: log.rows.into_iter().map(record).collect() }.for_request(request)
}
