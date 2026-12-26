use super::{CollectionDescription, NativeReadContext, Result, test_context};
use crate::telemetry::NativeDataset;
use crate::telemetry::{SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::{EngineReport, EngineReportKind, retained_synthesis::operational_reports::explain_rows};
use culprit_model::Counter;
use culprit_model::t;
use culprit_model::time::ResetMarker;
use culprit_model::{
    ErrorCode, SourceContinuity, SourceState, StateSourceCoverage, sections::change_capture::ChangeCaptureEntryKind,
};
use culprit_mssql::operations::cdc::{
    CdcReport, MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_STATUS_SOURCE, MssqlCdcData, MssqlCdcError,
    MssqlCdcObservation, MssqlCdcPermission, MssqlCdcScanSession, MssqlCdcStatus,
};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionTarget;
use culprit_protocol::SourcePartition;

fn context() -> NativeReadContext {
    test_context()
}
fn observation(data: MssqlCdcData, position: u32) -> crate::Observation {
    let point = MssqlCdcObservation {
        context: context(),
        database_id: 5,
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        position,
        reset: ResetMarker::Unknown,
        data,
    };
    crate::Observation::sample(
        point.source(),
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(Box::new(
            point,
        )))),
    )
}
pub(super) fn original() -> (CollectionDescription, Vec<crate::Observation>) {
    let status = MssqlCdcStatus {
        native_major: 16,
        native_edition: 3,
        enabled: Some(true),
        permission: MssqlCdcPermission::ViewDatabasePerformanceState,
        has_permission: Some(true),
        scan_layout_available: true,
        error_layout_available: true,
    };
    let scan = |session_id, transactions: u64| MssqlCdcScanSession {
        session_id,
        started_without_offset: Some("2019-12-31T21:00:00".into()),
        ended_without_offset: None,
        native_phase: Some("7 Last scan".into()),
        duration_seconds: Some(Counter::new(0)),
        error_count: Some(Counter::new(0)),
        transactions: Some(Counter::new(transactions)),
        log_records: Some(Counter::new(u64::MAX)),
        commands: None,
        failed_sessions: Some(Counter::new(1)),
        latency_seconds: Some(Counter::new(3)),
        last_commit_without_offset: None,
        last_cdc_commit_without_offset: Some("2019-12-31T21:00:00.123".into()),
        start_lsn: Some("00000016:00000058:0001".into()),
        current_lsn: Some("0".into()),
        end_lsn: None,
    };
    let error = MssqlCdcError {
        session_id: 7,
        phase_number: Some(2),
        entered_without_offset: Some("2019-12-31T21:00:00.999".into()),
        error_number: 2628,
        severity: 16,
        state: 1,
        start_lsn: Some("00000016:00000058:0001".into()),
        begin_lsn: None,
        sequence_value: Some("0".into()),
    };
    let rows = vec![
        observation(MssqlCdcData::Status(status), 1),
        observation(MssqlCdcData::ScanSession(Box::new(scan(0, 1000))), 1),
        observation(MssqlCdcData::ScanSession(Box::new(scan(7, 2))), 2),
        observation(MssqlCdcData::Error(error), 1),
    ];
    let owner = context();
    let source = CollectionDescription {
        target: owner.target,
        partition: owner.partition,
        source: "mssql-cdc".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc)),
            observed_from: owner.observed_from,
            observed_until: owner.observed_until,
            records: rows.len() as u32,
            sources: vec![
                StateSourceCoverage::collected(MSSQL_CDC_STATUS_SOURCE.into(), 1),
                StateSourceCoverage::collected(MSSQL_CDC_SCANS_SOURCE.into(), 2),
                StateSourceCoverage::collected(MSSQL_CDC_ERRORS_SOURCE.into(), 1),
            ],
        }),
    };
    (source, rows)
}
fn report(source: &CollectionDescription, rows: &[crate::Observation], read_complete: bool) -> Result<CdcReport> {
    let report = explain_rows(EngineReportKind::Mssql(MssqlReportKind::Cdc), source, rows, read_complete)?;
    let EngineReport::Mssql(MssqlReport::Cdc(mut reports)) = report else { panic!("another report") };
    Ok(reports.pop().unwrap())
}
#[test]
fn genuine_native_error_and_scan_points_keep_independent_roles_units_and_clocks() {
    let (source, rows) = original();
    let report = report(&source, &rows, true).unwrap();
    assert_eq!(report.source_state, SourceState::Collected);
    assert_eq!(report.enabled, Some(true));
    assert_eq!(report.entries.len(), 3);
    assert_eq!(report.entries[0].kind, ChangeCaptureEntryKind::Error);
    let aggregate = report.entries.iter().find(|entry| entry.kind == ChangeCaptureEntryKind::Aggregate).unwrap();
    let scan = report.entries.iter().find(|entry| entry.kind == ChangeCaptureEntryKind::ScanSession).unwrap();
    assert_eq!(aggregate.fields.iter().find(|field| field.key == "tran_count").unwrap().value.as_deref(), Some("1000"));
    assert_eq!(scan.fields.iter().find(|field| field.key == "tran_count").unwrap().value.as_deref(), Some("2"));
    assert_eq!(scan.fields.iter().find(|field| field.key == "end_time").unwrap().value, None);
    assert_eq!(
        scan.fields.iter().find(|field| field.key == "log_record_count").unwrap().value.as_deref(),
        Some("18446744073709551615")
    );
    assert!(report.entries[0].fields.iter().any(|field| field.value.as_deref() == Some("2019-12-31T21:00:00.999")));
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("00000016:00000058:0001"));
    for field in ["current_lag", "new_errors", "severity\":\"critical", "causal_share", "query_id"] {
        assert!(!json.contains(field), "{field}");
    }
}
#[test]
fn duplicates_and_partial_body_are_original_lower_bounds_without_counter_deltas() {
    let (mut source, mut rows) = original();
    let mut duplicate = rows[3].clone();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(point))) =
        &mut duplicate.body
    else {
        unreachable!()
    };
    point.position = 2;
    duplicate.key = point.key().unwrap();
    rows.push(duplicate);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        unreachable!()
    };
    header.records += 1;
    header.sources[2] = StateSourceCoverage::observed(MSSQL_CDC_ERRORS_SOURCE.into(), 2, false);
    let full = report(&source, &rows, true).unwrap();
    assert_eq!(full.entries.iter().filter(|entry| entry.kind == ChangeCaptureEntryKind::Error).count(), 2);
    assert_eq!(full.source_state, SourceState::Partial);
    let partial = report(&source, &rows[3..], false).unwrap();
    assert_eq!(partial.enabled, None);
    assert_eq!(partial.entries.len(), 2);
    assert_eq!(partial.source_state, SourceState::Partial);
    assert!(partial.limitations.iter().any(|value| value == &t!("view.cdc.limit.partial")));
}
#[test]
fn empty_retained_errors_disabled_and_unavailable_never_become_a_healthy_result() {
    let (mut source, mut rows) = original();
    rows.pop();
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        unreachable!()
    };
    header.records -= 1;
    header.sources[2] = StateSourceCoverage::collected(MSSQL_CDC_ERRORS_SOURCE.into(), 0);
    let empty = report(&source, &rows, true).unwrap();
    assert!(empty.entries.iter().all(|entry| entry.kind != ChangeCaptureEntryKind::Error));
    assert_eq!(empty.summary, t!("view.cdc.summary.recorded"));
    assert!(!empty.limitations.is_empty());
    rows.truncate(1);
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(point))) =
        &mut rows[0].body
    else {
        unreachable!()
    };
    let MssqlCdcData::Status(status) = &mut point.data else { unreachable!() };
    status.enabled = Some(false);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        unreachable!()
    };
    header.records = 1;
    header.sources[1] = StateSourceCoverage::not_applicable(MSSQL_CDC_SCANS_SOURCE.into());
    header.sources[2] = StateSourceCoverage::not_applicable(MSSQL_CDC_ERRORS_SOURCE.into());
    let disabled = report(&source, &rows, true).unwrap();
    assert_eq!(disabled.enabled, Some(false));
    assert_eq!(disabled.summary, t!("view.cdc.summary.disabled"));
    assert!(disabled.entries.is_empty());
}
#[test]
fn denied_layout_null_and_read_only_preserve_distinct_original_qualifications() {
    for code in [ErrorCode::PermissionDenied, ErrorCode::Unsupported, ErrorCode::QueryFailed] {
        let (mut source, mut rows) = original();
        rows.truncate(1);
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(point))) =
            &mut rows[0].body
        else {
            unreachable!()
        };
        let MssqlCdcData::Status(status) = &mut point.data else { unreachable!() };
        status.has_permission = Some(false);
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            unreachable!()
        };
        header.records = 1;
        for coverage in header.sources.iter_mut().skip(1) {
            *coverage = StateSourceCoverage::unavailable(coverage.source.clone(), code, None);
        }
        let denied = report(&source, &rows, true).unwrap();
        assert_eq!(denied.source_state, SourceState::Partial);
        assert!(denied.entries.is_empty());
        if code == ErrorCode::PermissionDenied {
            assert!(denied.limitations.iter().any(|value| value.contains("VIEW DATABASE PERFORMANCE STATE")));
        }
        let missing = report(&source, &[], false).unwrap();
        assert_eq!(missing.enabled, None);
        assert_eq!(missing.source_state, SourceState::Unavailable);
        assert!(!missing.limitations.iter().any(|value| value.contains("VIEW DATABASE STATE")));
    }
    let (source, mut rows) = original();
    for row in &mut rows {
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(point))) =
            &mut row.body
        else {
            unreachable!()
        };
        point.context.database_writable = Some(false);
    }
    let readonly = report(&source, &rows, true).unwrap();
    assert!(readonly.limitations.contains(&t!("view.cdc.limit.read_only")));
}
#[test]
fn wrong_engine_owner_scope_clock_database_and_invented_reset_are_refused() {
    for change in ["engine", "member", "epoch", "scope", "clock", "database", "reset", "dataset", "missing-source"] {
        let (mut source, mut rows) = original();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(point))) =
            &mut rows[0].body
        else {
            unreachable!()
        };
        match change {
            "engine" => {
                let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut point.context.partition else {
                    unreachable!()
                };
                member.native.id = "other".into();
            }
            "epoch" => {
                point.context.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
            }
            "scope" => {
                source.partition = SourcePartition::Target;
            }
            "clock" => {
                point.observed_at = "2020-01-01T00:00:02Z".into();
            }
            "database" => {
                point.database_id = 6;
            }
            "reset" => {
                point.reset = ResetMarker::Generation("not-cdc-reset".into());
            }
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    unreachable!()
                };
                header.dataset = SnapshotDataset::Operational;
            }
            _ => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    unreachable!()
                };
                header.sources.remove(0);
                header.records -= 1;
                rows.remove(0);
            }
        }
        assert!(report(&source, &rows, true).is_err(), "{change}");
    }
}
