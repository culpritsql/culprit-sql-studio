//! Synthetic original CDC conformance points. Native acceptance is a separate owned experiment.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_core::telemetry::NativeDataset;
pub use culprit_core::telemetry::fixture::cases::CdcCase;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_mssql::operations::cdc::{
    MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_STATUS_SOURCE, MssqlCdcData, MssqlCdcError,
    MssqlCdcObservation, MssqlCdcPermission, MssqlCdcScanSession, MssqlCdcStatus,
};
use culprit_mssql::operations::change_capture::ChangeCaptureSource;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn cdc_evidence(case: CdcCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let context = crate::capture_fixtures::change_capture::context(case != CdcCase::Secondary);
    let mut status = MssqlCdcStatus {
        native_major: 16,
        native_edition: 3,
        enabled: Some(true),
        permission: MssqlCdcPermission::ViewDatabasePerformanceState,
        has_permission: Some(true),
        scan_layout_available: true,
        error_layout_available: true,
    };
    let gap = match case {
        CdcCase::Disabled => {
            status.enabled = Some(false);
            None
        }
        CdcCase::PermissionDenied => {
            status.has_permission = Some(false);
            Some(ErrorCode::PermissionDenied)
        }
        CdcCase::Secondary => Some(ErrorCode::Unsupported),
        CdcCase::Unsupported => {
            status.scan_layout_available = false;
            status.error_layout_available = false;
            Some(ErrorCode::Unsupported)
        }
        CdcCase::UnknownFlag => {
            status.enabled = None;
            Some(ErrorCode::QueryFailed)
        }
        _ => None,
    };
    let mut data = vec![MssqlCdcData::Status(status)];
    let mut sources = vec![StateSourceCoverage::collected(MSSQL_CDC_STATUS_SOURCE.into(), 1)];
    for name in [MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_ERRORS_SOURCE] {
        if case == CdcCase::Disabled {
            sources.push(StateSourceCoverage::not_applicable(name.into()));
            continue;
        }
        if let Some(code) = gap {
            sources.push(StateSourceCoverage::unavailable(name.into(), code, None));
            continue;
        }
        if name == MSSQL_CDC_SCANS_SOURCE {
            if case == CdcCase::FailedScans {
                sources.push(StateSourceCoverage::unavailable(name.into(), ErrorCode::QueryFailed, None));
                continue;
            }
            data.push(MssqlCdcData::ScanSession(Box::new(MssqlCdcScanSession {
                session_id: 0,
                started_without_offset: Some("2019-12-31T23:00:00".into()),
                ended_without_offset: None,
                native_phase: Some("Aggregate".into()),
                duration_seconds: Some(Counter::new(0)),
                error_count: Some(Counter::new(1)),
                transactions: Some(Counter::new(2)),
                log_records: Some(Counter::new(8)),
                commands: None,
                failed_sessions: Some(Counter::new(1)),
                latency_seconds: Some(Counter::new(3)),
                last_commit_without_offset: None,
                last_cdc_commit_without_offset: None,
                start_lsn: Some("0".into()),
                current_lsn: Some("0".into()),
                end_lsn: None,
            })));
            sources.push(StateSourceCoverage::collected(name.into(), 1));
        } else if case == CdcCase::NoRetainedErrors {
            sources.push(StateSourceCoverage::collected(name.into(), 0));
        } else {
            data.push(MssqlCdcData::Error(MssqlCdcError {
                session_id: 7,
                phase_number: Some(2),
                entered_without_offset: Some("2019-12-31T23:00:00.999".into()),
                error_number: 2628,
                severity: 16,
                state: 1,
                start_lsn: Some("00000016:00000058:0001".into()),
                begin_lsn: None,
                sequence_value: Some("0".into()),
            }));
            sources.push(StateSourceCoverage::observed(name.into(), 1, case != CdcCase::PartialErrors));
        }
    }
    let rows = data
        .into_iter()
        .map(|data| {
            let point = MssqlCdcObservation {
                context: context.clone(),
                database_id: 5,
                observed_at: "2020-01-01T00:00:00.500Z".into(),
                position: 1,
                reset: culprit_model::ResetMarker::Unknown,
                data,
            };
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                point.source(),
                point.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlCdc(Box::new(point)),
                )),
            ))
        })
        .collect::<Vec<_>>();
    let source = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: "mssql-cdc".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc)),
            observed_from: context.observed_from,
            observed_until: context.observed_until,
            records: rows.len() as u32,
            sources,
        }),
    };
    assert!(MssqlChangeCaptureFamily::Cdc.accepts_header(source.observation.snapshot().unwrap()));
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    (source, rows)
}
