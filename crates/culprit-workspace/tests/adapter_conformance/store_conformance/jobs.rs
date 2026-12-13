use super::*;
use crate::capture_fixtures::jobs::{JobsCase, assert_jobs_capture, jobs_evidence, jobs_evidence_cases};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::TelemetryStream;
use std::sync::atomic::Ordering;
const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
pub async fn job_views_run_nulls_lifetime_counters_and_original_receipts_round_trip_without_sql_recovery<
    H: StoreEvidenceHarness,
>() {
    for (source, records) in jobs_evidence_cases()
        .into_iter()
        .chain(crate::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence_cases())
        .chain(crate::capture_fixtures::mysql_events::mysql_events_evidence_cases())
        .chain(crate::capture_fixtures::job_executions::job_execution_evidence_cases())
    {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let opened = fixture.recovery.object_reads.load(Ordering::SeqCst);
        fixture.replies(fixture.rows.iter().map(|row| vec![row.clone()]).collect());
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, FAMILY, EvidenceReadBudget { page_rows: 1, ..Default::default() }, None)
            .await
            .unwrap();
        assert_jobs_capture(&capture, &source, &records);
        assert_eq!(capture.metrics().selected_rows as usize, records.len());
        assert_eq!(capture.metrics().recovery_objects, 0);
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opened);
    }
}
pub async fn missing_job_rows_keep_original_header_counts_and_cannot_supply_complete_or_empty_history<
    H: StoreEvidenceHarness,
>() {
    let (source, records) = jobs_evidence(JobsCase::Failed);
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let mut rows = fixture.rows.clone();
    rows.remove(0);
    fixture.replies(vec![rows]);
    let capture =
        fixture.reader().read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None).await.unwrap();
    assert!(!capture.is_read_complete());
    assert_eq!(capture.source(), &source);
    assert_eq!(capture.records().len(), records.len() - 1);
    assert_eq!(capture.source().observation.snapshot().unwrap().records as usize, records.len());
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    for actual in capture.records() {
        assert!(records.contains(&actual.row().record));
    }
}
pub async fn altered_native_outcome_clock_or_reported_label_is_rejected_before_any_recovery_access<
    H: StoreEvidenceHarness,
>() {
    let (source, records) = jobs_evidence(JobsCase::Failed);
    let fixture = Fixture::new::<H>(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    let kind = schema.columns().iter().position(|column| column.name == "FactKind").unwrap();
    let index = fixture.rows.iter().position(|row| row[kind] == json!("postgres:timescale-job-run")).unwrap();
    let opened = fixture.recovery.object_reads.load(Ordering::SeqCst);
    for (pointer, value) in [
        ("/succeeded", json!(true)),
        ("/started_at", json!("2026-11-15T11:00:00.000002Z")),
        ("/procedure/label/name", json!("another_reported_label")),
        ("/native_run_id", json!("9007199254740992")),
    ] {
        let mut rows = fixture.rows.clone();
        let mut details: Value = serde_json::from_str(rows[index][column].as_str().unwrap()).unwrap();
        *details.pointer_mut(pointer).unwrap() = value;
        rows[index][column] = json!(serde_json::to_string(&details).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{pointer}");
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), opened);
    }
}

pub async fn agent_original_scope_native_nulls_and_partial_history_survive_missing_body_without_recovery<
    H: StoreEvidenceHarness,
>() {
    let (source, records) = crate::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence(
        crate::capture_fixtures::mssql_agent_jobs::MssqlAgentJobsCase::NullServiceStatus,
    );
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let mut rows = fixture.rows.clone();
    rows.remove(0);
    fixture.replies(vec![rows]);
    let capture =
        fixture.reader().read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None).await.unwrap();
    assert!(!capture.is_read_complete());
    assert_eq!(capture.source(), &source);
    assert_eq!(capture.records().len() + 1, records.len());
    assert_eq!(capture.source().observation.snapshot().unwrap().records as usize, records.len());
    assert_eq!(capture.metrics().recovery_objects, 0);
    for record in capture.records() {
        assert!(records.contains(&record.row().record));
    }
}
pub async fn agent_job_guid_local_time_and_history_status_tamper_fail_before_recovery<H: StoreEvidenceHarness>() {
    let (source, records) = crate::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence(
        crate::capture_fixtures::mssql_agent_jobs::MssqlAgentJobsCase::Failed,
    );
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
    let details_column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
    let kind_column = schema.columns().iter().position(|column| column.name == "FactKind").unwrap();
    let history = fixture.rows.iter().position(|row| row[kind_column] == json!("mssql:mssql-agent-history")).unwrap();
    for (pointer, replacement) in [
        ("/job_id", json!("dddddddd-1111-2222-3333-eeeeeeeeeeee")),
        ("/run_status", json!(1)),
        ("/run_duration", json!("250102")),
    ] {
        let mut rows = fixture.rows.clone();
        let mut details: Value = serde_json::from_str(rows[history][details_column].as_str().unwrap()).unwrap();
        *details.pointer_mut(pointer).unwrap() = replacement;
        rows[history][details_column] = json!(serde_json::to_string(&details).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{pointer}");
    }
}
