//! Synthetic original change-feed points; these do not attest native support or collection cost.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_core::telemetry::NativeDataset;
pub use culprit_core::telemetry::fixture::cases::ChangeFeedCase;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::operations::change_capture::ChangeCaptureSource;
use culprit_mssql::operations::change_feed::{
    MSSQL_CHANGE_FEED_ERRORS_SOURCE, MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_STATUS_SOURCE,
    MssqlChangeFeedAvailability, MssqlChangeFeedData, MssqlChangeFeedError, MssqlChangeFeedObservation,
    MssqlChangeFeedScanSession,
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn change_feed_evidence(case: ChangeFeedCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let context = crate::capture_fixtures::change_capture::context(case != ChangeFeedCase::Secondary);
    let mut availability = MssqlChangeFeedAvailability {
        native_major: 16,
        native_edition: 3,
        has_database_state: Some(true),
        has_database_performance_state: Some(false),
        scan_layout_available: true,
        error_layout_available: true,
    };
    let gap = match case {
        ChangeFeedCase::PermissionDenied => {
            availability.has_database_state = Some(false);
            Some(ErrorCode::PermissionDenied)
        }
        ChangeFeedCase::UnknownPermission => {
            availability.has_database_state = None;
            availability.has_database_performance_state = None;
            Some(CollectionStop::SourceUnavailable.error().code)
        }
        ChangeFeedCase::Unsupported => {
            availability.scan_layout_available = false;
            availability.error_layout_available = false;
            Some(ErrorCode::Unsupported)
        }
        ChangeFeedCase::Secondary => Some(ErrorCode::Unsupported),
        _ => None,
    };
    let mut data = vec![(MssqlChangeFeedData::Availability(availability), 1)];
    let mut sources = vec![StateSourceCoverage::collected(MSSQL_CHANGE_FEED_STATUS_SOURCE.into(), 1)];
    for name in [MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_ERRORS_SOURCE] {
        if let Some(code) = gap {
            sources.push(StateSourceCoverage::unavailable(name.into(), code, None));
            continue;
        }
        if case == ChangeFeedCase::Empty {
            sources.push(StateSourceCoverage::collected(name.into(), 0));
            continue;
        }
        if name == MSSQL_CHANGE_FEED_SCANS_SOURCE {
            if case == ChangeFeedCase::ScanFailure {
                sources.push(StateSourceCoverage::unavailable(name.into(), ErrorCode::QueryFailed, None));
                continue;
            }
            for (position, session_id) in [(1, 0), (2, 7)] {
                let missing = case == ChangeFeedCase::NativeNulls;
                data.push((
                    MssqlChangeFeedData::ScanSession(Box::new(MssqlChangeFeedScanSession {
                        session_id,
                        started_without_offset: Some("2019-12-31T23:00:00".into()),
                        ended_without_offset: None,
                        native_phase: Some(
                            if session_id == 0 { "Aggregate" } else { "7: Last scan, publish and commit" }.into(),
                        ),
                        duration_seconds: Some(Counter::new(0)),
                        error_count: Some(Counter::new(1)),
                        transactions: (!missing).then(|| Counter::new(9_007_199_254_740_993)),
                        log_records: Some(Counter::new(8)),
                        commands: None,
                        schema_changes: Some(Counter::new(0)),
                        empty_scans: Some(Counter::new(2)),
                        failed_sessions: Some(Counter::new(1)),
                        latency_seconds: (!missing).then(|| Counter::new(3)),
                        processed_commit_without_offset: None,
                        batch_start_lsn: Some("0".into()),
                        currently_processed_lsn: Some("0".into()),
                        batch_end_lsn: None,
                        processed_commit_lsn: None,
                    })),
                    position,
                ));
            }
            sources.push(StateSourceCoverage::collected(name.into(), 2));
        } else {
            for (position, session_id, task) in [(1, 7, 3), (2, 0, 5)] {
                let missing = case == ChangeFeedCase::NativeNulls || task == 5;
                data.push((
                    MssqlChangeFeedData::Error(Box::new(MssqlChangeFeedError {
                        session_id,
                        source_task: if case == ChangeFeedCase::UnknownTask { Some(255) } else { Some(task) },
                        table_id: (!missing).then_some(410),
                        table_group_id: (!missing).then(|| "10000000-0000-0000-0000-000000000001".into()),
                        capture_phase_number: (!missing).then_some(7),
                        entered_without_offset: Some("2019-12-31T23:00:00.999".into()),
                        error_number: 2628,
                        severity: 16,
                        state: 1,
                        command_id: (!missing).then_some(0),
                        batch_start_lsn: Some("0".into()),
                        batch_end_lsn: Some("0".into()),
                        transaction_begin_lsn: None,
                        transaction_commit_lsn: None,
                        sequence_value: Some("00000016:00000058:0001".into()),
                    })),
                    position,
                ));
            }
            sources.push(StateSourceCoverage::observed(name.into(), 2, case != ChangeFeedCase::PartialErrors));
        }
    }
    let rows = data
        .into_iter()
        .map(|(data, position)| {
            let point = MssqlChangeFeedObservation {
                context: context.clone(),
                database_id: 5,
                observed_at: "2020-01-01T00:00:00.500Z".into(),
                position,
                reset: culprit_model::ResetMarker::Unknown,
                data,
            };
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                point.source(),
                point.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlChangeFeed(Box::new(point)),
                )),
            ))
        })
        .collect::<Vec<_>>();
    let source = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: "mssql-change-feed".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed)),
            observed_from: context.observed_from,
            observed_until: context.observed_until,
            records: rows.len() as u32,
            sources,
        }),
    };
    assert!(MssqlChangeCaptureFamily::ChangeFeed.accepts_header(source.observation.snapshot().unwrap()));
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    (source, rows)
}
