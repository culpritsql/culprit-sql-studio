//! Compare disabled, enabled and genuinely failed CDC originals through Workspace.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::operations::change_capture::ChangeCapturePoint;
use culprit_mssql::{
    operations::cdc::{MssqlCdcData, MssqlCdcPermission, MssqlCdcScanSession, MssqlCdcStatus},
    resources::session_read::NativeReadSettlement,
};

use culprit_mssql_portable::capture::MssqlDataset;

use super::{Captured, OwnedCaptures};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{NativeActivityIdentity, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::row::invalid_data;
use culprit_mssql_provider::native_test_support::{
    CdcFixture, PRIVATE_PAYLOAD, finish_case, receipt_directory, save_cost_receipt,
};
use culprit_protocol::CollectionStatus;
use culprit_read::cancellation::CollectionCancellation;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::time::Instant;

const CASE_TIMEOUT: Duration = Duration::from_secs(90);

async fn exercise(fixture: &mut CdcFixture, stages: &mut Vec<Value>, cancel: &CollectionCancellation) -> Result<Value> {
    fixture.check_prerequisites().await?;
    let mut captures = OwnedCaptures::new(fixture.provider())?;
    let disabled = capture(&mut captures, stages, "original-disabled", cancel).await?;
    assert_eq!(status(&disabled).enabled, Some(false), "never disable another fixture's preexisting CDC");
    fixture.enable_and_scan().await?;
    let enabled = capture(&mut captures, stages, "original-enabled-progress", cancel).await?;
    assert_eq!(status(&enabled).enabled, Some(true));
    assert_eq!(status(&enabled).permission, MssqlCdcPermission::ViewDatabasePerformanceState);
    assert_eq!(status(&enabled).has_permission, Some(true));
    assert!(status(&enabled).scan_layout_available && status(&enabled).error_layout_available);
    assert!(enabled.records.iter().any(|row|matches!(&row.record,TelemetryRecord::Operational(row) if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlCdc(point))) if matches!(&point.data,MssqlCdcData::ScanSession(_))))),"require genuine native scan rows, not enabled metadata alone");
    assert!(
        has_processed_scan(&enabled),
        "require genuine native processed transaction/log work after the exact owned insert"
    );
    let (denied_error, scan_error_number) = fixture.produce_conversion_failure().await?;
    let scan_failed = scan_error_number != 0;
    let failed = capture(&mut captures, stages, "original-retained-error", cancel).await?;
    let errors = failed
        .records
        .iter()
        .filter_map(|row| match &row.record {
            TelemetryRecord::Operational(row) => match &row.body {
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCdc(point),
                )) => match &point.data {
                    MssqlCdcData::Error(error) => Some(error),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>();
    let conversion = errors
        .iter()
        .find(|error| matches!(error.error_number, 8114 | 8115))
        .expect("require a genuine documented native conversion error, not a skipped or synthesized positive");
    assert!(conversion.session_id > 0 && conversion.phase_number.is_some_and(|phase| phase > 0));
    for lsn in [&conversion.start_lsn, &conversion.sequence_value] {
        assert!(
            lsn.as_ref().is_some_and(|value| value.bytes().any(|byte| byte.is_ascii_hexdigit() && byte != b'0')),
            "the controlled failure needs an actual nonzero native log address"
        );
    }
    assert!(
        errors.iter().any(|error| error.error_number == 22859
            && error.session_id == conversion.session_id
            && error.phase_number == conversion.phase_number
            && error.start_lsn == conversion.start_lsn
            && error.sequence_value == conversion.sequence_value),
        "the original native processing-failure wrapper must identify the same controlled scan and log record"
    );
    assert!(
        scan_sessions(&failed).any(|scan| scan.session_id == conversion.session_id
            && positive_counter(&scan.error_count)
            && positive_counter(&scan.failed_sessions)),
        "the same original scan must report genuine failed processing"
    );
    assert!(!serde_json::to_string(&failed.records).unwrap().contains(&PRIVATE_PAYLOAD.to_string()));
    assert_eq!(disabled.source()?.target, enabled.source()?.target);
    assert_eq!(enabled.source()?.target, failed.source()?.target);
    assert_eq!(disabled.source()?.partition, enabled.source()?.partition);
    assert_eq!(enabled.source()?.partition, failed.source()?.partition);
    assert_eq!(source_session(&disabled), source_session(&enabled));
    assert_eq!(source_session(&enabled), source_session(&failed));
    for original in [&disabled, &enabled, &failed] {
        captures.verify_retained(original).await?;
    }
    Ok(
        json!({"native_denied_error_number":denied_error,"documented_scan_returned_error":scan_failed,"documented_scan_error_number":scan_error_number,"genuine_processing_error":true,"cdc_source_dispatches":[disabled.manifest.source_queries,enabled.manifest.source_queries,failed.manifest.source_queries],"source_stats_session_setup_dispatches":1,"source_stats_session_reused":true,"native_session_work_is_partial_self_observation":true,"login_and_logon_trigger_work_measured":false,"new_error_count_calculated":false,"counter_continuity_qualified":false,"native_local_times_converted_to_utc":false,"cost_qualified":false}),
    )
}
async fn capture(
    captures: &mut OwnedCaptures,
    stages: &mut Vec<Value>,
    stage: &str,
    cancel: &CollectionCancellation,
) -> Result<Captured> {
    Box::pin(async {
        if cancel.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        let captured = Box::pin(captures.capture(
            CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc))),
            cancel,
        ))
        .await?;
        stages.push(json!({"stage":stage,"manifest":captured.manifest,"records":captured.records}));
        assert_eq!(captured.manifest.status, CollectionStatus::Complete);
        assert_eq!(captured.source()?.continuity, SourceContinuity::Unverified);
        let recipe = crate::registry::mssql::recipes::declarations()
            .into_iter()
            .find(|recipe| recipe.id == "mssql.cdc")
            .expect("production CDC recipe");
        assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
        assert!(captured.manifest.source_queries <= recipe.budget.max_queries);
        assert!(captured.source()?.partition.is_qualified());
        assert_eq!(captured.source()?.target.database().unwrap().incarnation, None);
        for row in &captured.records {
            let TelemetryRecord::Operational(row) = &row.record else {
                return Err(invalid_data());
            };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlCdc(point),
            )) = &row.body
            else {
                return Err(invalid_data());
            };
            assert!(captured.source()?.accepts_change_capture_point(ChangeCapturePoint::Cdc(point)));
            assert_eq!(point.reset, culprit_model::time::ResetMarker::Unknown);
        }
        Ok(captured)
    })
    .await
}
fn positive_counter(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
}
fn scan_sessions(captured: &Captured) -> impl Iterator<Item = &MssqlCdcScanSession> {
    captured.records.iter().filter_map(|row| {
        let TelemetryRecord::Operational(row) = &row.record else {
            return None;
        };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCdc(point),
        )) = &row.body
        else {
            return None;
        };
        let MssqlCdcData::ScanSession(scan) = &point.data else {
            return None;
        };
        Some(scan.as_ref())
    })
}
fn has_processed_scan(captured: &Captured) -> bool {
    scan_sessions(captured).any(|scan| positive_counter(&scan.transactions) && positive_counter(&scan.log_records))
}
fn source_session(captured: &Captured) -> &NativeActivityIdentity {
    let metrics = captured.manifest.read_metrics.as_ref().expect("original native reader accounting");
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlSessionReadWork(work),
    )) = metrics.native_session_work.as_deref().expect("original native source session")
    else {
        panic!()
    };
    assert_eq!(work.settlement, NativeReadSettlement::Quiescent);
    let interval = work.interval.as_ref().expect("native self-observation interval");
    assert_eq!(interval.initial.query_ordinal, 3);
    assert_eq!(interval.latest.as_ref().unwrap().query_ordinal, captured.manifest.source_queries);
    &interval.session
}
fn status(captured: &Captured) -> &MssqlCdcStatus {
    captured
        .records
        .iter()
        .find_map(|row| match &row.record {
            TelemetryRecord::Operational(row) => match &row.body {
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCdc(point),
                )) => match &point.data {
                    MssqlCdcData::Status(status) => Some(status),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
        .expect("genuine original native CDC status")
}
#[tokio::test]
#[ignore = "requires explicit mssql-agent nonce-owned SQLServer2022+ fixture; CDC/table/user/scan work is fixture-only, never production collection"]
async fn owned_cdc_status_permission_progress_and_retained_error_are_original_bounded_points() {
    Box::pin(run_owned()).await;
}
async fn run_owned() {
    let cancel = CollectionCancellation::default();
    let mut fixture = Box::new(CdcFixture::open(&cancel).await.unwrap());
    let mut stages = Vec::new();
    let (expired, result) = finish_case(
        Instant::now() + CASE_TIMEOUT,
        &cancel,
        AssertUnwindSafe(Box::pin(exercise(&mut fixture, &mut stages, &cancel))).catch_unwind(),
    )
    .await;
    let cleanup = AssertUnwindSafe(Box::pin(fixture.cleanup())).catch_unwind().await;
    let mut receipt = fixture.accounting();
    let outcome = json!({
        "successful": !expired && matches!(&result, Ok(Ok(_))) && matches!(&cleanup, Ok(Ok(()))),
        "expired": expired,
        "initial_owned_admission_queries": 1,
        "initial_owned_session_setup_dispatches": 1,
        "native_source_and_fixture_work_separate": true,
        "stages": stages,
        "result": result.as_ref().ok().and_then(|result| result.as_ref().ok()),
        "case_error": result.as_ref().ok().and_then(|result| result.as_ref().err()).map(|error| error.code),
        "case_error_detail": result.as_ref().ok().and_then(|result| result.as_ref().err()).and_then(|error| error.detail),
        "cleanup_error": cleanup.as_ref().ok().and_then(|result| result.as_ref().err()).map(|error| error.code),
        "cleanup_error_detail": cleanup.as_ref().ok().and_then(|result| result.as_ref().err()).and_then(|error| error.detail),
        "cost_qualified": false,
    });
    receipt.extend(outcome.as_object().unwrap().clone());
    save_cost_receipt(&receipt_directory(), "cdc-owned-failure-progress", &Value::Object(receipt)).unwrap();
    match result {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => {
            result.unwrap();
        }
    }
    match cleanup {
        Err(panic) => std::panic::resume_unwind(panic),
        Ok(result) => {
            result.unwrap();
        }
    }
    assert!(!expired, "original native work must settle inside its owned case bound");
}

#[test]
fn native_cdc_archive_phases_keep_their_actual_future_and_output_storage_bounded() {
    fn bytes<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> usize {
        std::mem::size_of::<F>()
    }
    const MAX_INLINE_BYTES: usize = 4 * 1024;
    type Exercise = (&'static mut CdcFixture, &'static mut Vec<Value>, &'static CollectionCancellation);
    type Capture = (&'static mut OwnedCaptures, &'static mut Vec<Value>, &'static CollectionCancellation);
    let phases = [
        ("owned case", bytes(|()| run_owned())),
        (
            "original source capture",
            bytes(|(owner, stages, cancellation): Capture| capture(owner, stages, "size-only", cancellation)),
        ),
        (
            "strict native phases",
            bytes(|(fixture, stages, cancellation): Exercise| exercise(fixture, stages, cancellation)),
        ),
    ];
    for (phase, size) in phases {
        assert!(size <= MAX_INLINE_BYTES, "{phase} future inlines {size} bytes");
    }
    assert!(std::mem::size_of::<Captured>() <= MAX_INLINE_BYTES);
}
