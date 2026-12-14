use super::fixture::Fixture;
use crate::capture_fixtures::current_request_work::current_request_work_evidence_cases;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::coverage::SourceState;
use culprit_model::{
    CaptureIdentity,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::TelemetryStream;
use culprit_workspace::collected_resources;

const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

fn raw(source: &CollectionDescription, records: &[TelemetryRecord]) -> CurrentRequestWorkSnapshot {
    let (profile, snapshot, result) = source.observation.current_request_work_result().unwrap();
    CurrentRequestWorkSnapshot {
        profile,
        source: source.source.clone(),
        context: result.read_context(source, snapshot),
        coverage: snapshot.sources[0].clone(),
        result: result.clone(),
        observations: records
            .iter()
            .map(|record| {
                let TelemetryRecord::Operational(obs) = record else { panic!() };
                obs.clone()
            })
            .collect(),
    }
}

#[tokio::test]
async fn captured_native_work_reuses_the_same_pure_report_and_retains_raw_context_once() {
    let cases = current_request_work_evidence_cases();
    assert_eq!(cases.len(), 13);
    for (source, records) in cases.into_iter().take(12) {
        let expected = culprit_core::analysis::current_request_work::explain(&raw(&source, &records), true).unwrap();
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opens = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let analysis = collected_resources::current_request_work(&capture).unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        assert!(analysis.context.records.iter().zip(&records).all(|(actual, expected)| actual.row.record == *expected));
        assert_eq!(analysis.context.metrics.recovery_objects, 0);
        assert_eq!(fixture.recovery_object_reads(), opens);
        if let Some(entry) = analysis.report.entries.first() {
            for (key, value) in [
                ("rows_examined", "9007199254740993"),
                ("timer_wait_ps", "18446744073709551615"),
                ("created_tmp_disk_tables", "0"),
            ] {
                let key = format!("view.current_request_work.metric.{key}");
                assert_eq!(entry.metrics.iter().find(|metric| metric.is(&key)).unwrap().text.as_deref(), Some(value));
            }
        }
        let report = serde_json::to_value(&analysis.report).unwrap();
        for field in ["snapshot", "workload", "sql", "plan", "percent", "spill_bytes"] {
            assert!(report.get(field).is_none(), "{field}");
        }
        for private in ["private-current-work-client", "private-current-work-login", "private-current-work-sql"] {
            assert!(!report.to_string().contains(private));
        }
    }
}

#[tokio::test]
async fn clickhouse_current_request_replay_keeps_exact_owner_metrics_and_the_original_read_gap() {
    let (source, records) = crate::capture_fixtures::current_request_work::clickhouse_current_request_work_evidence();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let opens = fixture.recovery_object_reads();
    let capture = fixture.read_families(FAMILY).await;
    let analysis = collected_resources::current_request_work(&capture).unwrap();
    let [entry] = analysis.report.entries.as_slice() else { panic!("one checked request observation") };
    let TelemetryRecord::Operational(row) = &records[0] else { panic!("one retained work record") };
    assert_eq!(entry.observation_key, row.key);
    assert_eq!(analysis.report.binding, FocusedRequestBinding::Matched);
    assert_eq!(analysis.report.membership, FocusedRequestMembership::Observed);
    assert!(matches!(entry.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
    let fields = entry.metrics.iter().map(|metric| (metric.key.as_str(), metric.text.as_deref())).collect::<Vec<_>>();
    assert_eq!(
        fields,
        [
            ("view.current_request_work.clickhouse.memory", Some("0")),
            ("view.current_request_work.clickhouse.read_rows", Some("32")),
            ("view.current_request_work.clickhouse.read_bytes", Some("9007199254740993")),
            ("view.current_request_work.clickhouse.written_rows", Some("0")),
            ("view.current_request_work.clickhouse.written_bytes", Some("0")),
            ("view.current_request_work.clickhouse.elapsed", Some("30000000")),
        ],
    );
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.context.records[0].row.record, records[0]);
    assert_eq!(fixture.recovery_object_reads(), opens);

    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let partial = fixture.read_families(FAMILY).await;
    let replay = collected_resources::current_request_work(&partial).unwrap();
    assert!(!replay.report.read_complete);
    assert_eq!(replay.report.binding, FocusedRequestBinding::Matched);
    assert_eq!(replay.report.membership, FocusedRequestMembership::Observed);
    assert_eq!(replay.report.native_rows, 1);
    assert!(replay.report.entries.is_empty());
    assert_eq!(replay.context.source, source);
}

#[tokio::test]
async fn absent_warehouse_rows_keep_original_positive_membership_without_promoting_complete_empty() {
    let (source, records) = current_request_work_evidence_cases().remove(0);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = collected_resources::current_request_work(&capture).unwrap();
    assert!(!capture.is_read_complete());
    assert!(analysis.report.entries.is_empty());
    assert_eq!(analysis.report.membership, FocusedRequestMembership::Observed);
    assert_eq!(analysis.report.native_rows, 1);
    assert_eq!(analysis.report.observed_rows, 0);
    assert_eq!(analysis.report.source_state, SourceState::Partial);
    let (_, operational) = culprit_core::retained_synthesis::collected_resources::explain_operational_in(
        &capture,
        culprit_core::LocalCaptureAnalysisKind::CurrentRequestWork,
        &culprit_portable_roster::builtin_roster(),
        &Default::default(),
    )
    .unwrap();
    let culprit_core::LocalSnapshotReport::CurrentRequestWork(operational) = operational else { panic!() };
    let reason = analysis.report.source_reason.as_ref().unwrap();
    assert_eq!(reason.source(), Some(&culprit_model::message!("engine.collected_resources.incomplete_read")));
    assert_eq!(serde_json::to_value(&*operational).unwrap(), serde_json::to_value(&analysis.report).unwrap());
    assert_eq!(analysis.context.source, source);
    assert!(analysis.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
}

#[tokio::test]
async fn missing_and_changed_requests_or_denied_source_remain_native_unknowns_after_complete_archive_read() {
    for (source, records) in current_request_work_evidence_cases().into_iter().filter(|(_, records)| records.is_empty())
    {
        let (_, snapshot, result) = source.observation.current_request_work_result().unwrap();
        let fixture = Fixture::new(source.clone(), records).await;
        let capture = fixture.read_families(FAMILY).await;
        let analysis = collected_resources::current_request_work(&capture).unwrap();
        assert!(capture.is_read_complete());
        assert!(analysis.report.entries.is_empty());
        assert_eq!(analysis.report.native_rows, 0);
        assert_eq!(analysis.report.observed_rows, 0);
        assert_eq!(analysis.report.membership, result.membership);
        assert_eq!(analysis.report.source_state, snapshot.sources[0].state);
        assert_ne!(analysis.report.source_state, SourceState::Empty);
    }
}

#[tokio::test]
async fn preview_only_current_sql_is_a_read_gap_until_explicit_authenticated_hydration() {
    let (source, records) = current_request_work_evidence_cases().pop().unwrap();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let opens = fixture.recovery_object_reads();
    let preview = fixture.read_families(FAMILY).await;
    let incomplete = collected_resources::current_request_work(&preview).unwrap();
    assert!(incomplete.report.entries.is_empty());
    assert_eq!(incomplete.report.source_state, SourceState::Partial);
    assert_eq!(incomplete.report.native_rows, 1);
    assert_eq!(incomplete.report.observed_rows, 0);
    assert_eq!(incomplete.report.membership, FocusedRequestMembership::Observed);
    assert!(preview.gaps().iter().any(|gap| matches!(
        gap.reason,
        EvidenceGapReason::DetailInRecovery | EvidenceGapReason::NativeRepresentationRequired
    )));
    assert_eq!(fixture.recovery_object_reads(), opens);
    let hydrated = fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await;
    let analysis = collected_resources::current_request_work(&hydrated).unwrap();
    let expected = culprit_core::analysis::current_request_work::explain(&raw(&source, &records), true).unwrap();
    assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(analysis.context.source, source);
    assert_eq!(hydrated.metrics().recovery_objects, 1);
    assert_eq!(analysis.context.records[0].row.record, records[0]);
    assert_eq!(fixture.recovery_object_reads() - opens, 1);
}

#[tokio::test]
async fn missing_warehouse_current_work_is_never_recovered_from_an_unrequested_native_payload() {
    let (source, records) = current_request_work_evidence_cases().pop().unwrap();
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let opens = fixture.recovery_object_reads();
    let capture = fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await;
    let analysis = collected_resources::current_request_work(&capture).unwrap();
    assert!(analysis.report.entries.is_empty());
    assert_eq!(analysis.report.source_state, SourceState::Partial);
    assert_eq!(analysis.context.source, source);
    assert_eq!(fixture.recovery_object_reads(), opens);
    assert_eq!(analysis.context.read_gaps[0].reason, EvidenceGapReason::MissingRows);
}

#[tokio::test]
async fn wrong_requested_family_cannot_supply_an_empty_current_request_report() {
    let (source, records) = current_request_work_evidence_cases().remove(0);
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    assert!(collected_resources::current_request_work(&capture).is_err());
}

#[test]
fn future_or_recycled_native_points_cannot_be_sealed_under_the_original_header() {
    let (source, records) = current_request_work_evidence_cases().remove(0);
    let capture = CaptureIdentity { observation_id: "invalid-current-work-point".into(), revision: None };
    for (field, value) in [("clock", "2021-01-01T00:00:00Z"), ("thread", "108"), ("event", "99")] {
        let mut record = records[0].clone();
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                    culprit_core::facts::MysqlFact::CurrentRequestWork(point),
                )),
            ..
        }) = &mut record
        else {
            panic!()
        };
        match field {
            "clock" => point.observed_at = value.into(),
            "thread" => point.work.thread_id = value.into(),
            _ => point.work.statement_event_id = value.into(),
        };
        assert!(ExportedRecord::new(&source, &capture, record).is_err(), "{field}");
    }
}

#[tokio::test]
async fn postgres_copy_replays_the_shared_native_view_with_exact_counts_and_independent_read_gaps() {
    for (source, records) in
        crate::capture_fixtures::current_request_work::postgres_copy::postgres_copy_evidence_cases()
    {
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opens = fixture.recovery_object_reads();
        let preview = fixture.read_families(FAMILY).await;
        let expected = culprit_core::analysis::current_request_work::explain(&raw(&source, &records), true).unwrap();
        let long = records.iter().any(|row| {
            row.definition_payloads()
                .any(|field| matches!(field.payload,DefinitionPayload::Available{text,..}if text.len()>1024))
        });
        let capture = if long {
            let gap = collected_resources::current_request_work(&preview).unwrap();
            assert_eq!(gap.report.native_rows, 1);
            assert_eq!(gap.report.observed_rows, 0);
            assert_eq!(gap.report.membership, FocusedRequestMembership::Observed);
            assert!(gap.report.entries.is_empty());
            assert!(!gap.report.read_complete);
            assert_eq!(fixture.recovery_object_reads(), opens);
            fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await
        } else {
            preview
        };
        let analysis = collected_resources::current_request_work(&capture).unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        if let Some(entry) = analysis.report.entries.first() {
            for (key, value) in [
                ("bytes_processed", "9007199254740993"),
                ("bytes_total", "0"),
                ("tuples_processed", "9007199254740993"),
            ] {
                let key = format!("view.current_request_work.copy.metric.{key}");
                assert_eq!(entry.metrics.iter().find(|metric| metric.is(&key)).unwrap().text.as_deref(), Some(value));
            }
            assert!(
                entry.metrics.iter().all(|metric| !metric.is("view.current_request_work.copy.metric.tuples_skipped"))
            );
        }
        assert_eq!(fixture.recovery_object_reads() - opens, usize::from(long));
        assert_eq!(analysis.context.metrics.recovery_objects, u32::from(long));
    }
}

#[tokio::test]
async fn missing_archived_copy_point_cannot_become_a_complete_empty_or_request_completion() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::postgres_copy::postgres_copy_evidence_cases().remove(0);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = collected_resources::current_request_work(&capture).unwrap();
    assert!(!analysis.report.read_complete);
    assert!(analysis.report.entries.is_empty());
    assert_eq!(analysis.report.native_rows, 1);
    assert_eq!(analysis.report.observed_rows, 0);
    assert_eq!(analysis.report.membership, FocusedRequestMembership::Observed);
    assert_eq!(analysis.report.source_state, SourceState::Partial);
    assert_eq!(analysis.context.source, source);
}

#[tokio::test]
async fn mssql_request_work_replays_its_own_counter_population_and_independent_cache_endpoints() {
    for (source, records) in crate::capture_fixtures::current_request_work::mssql::mssql_current_work_evidence_cases() {
        let expected = culprit_core::analysis::current_request_work::explain(&raw(&source, &records), true).unwrap();
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families(FAMILY).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        crate::capture_fixtures::current_request_work::assert_current_request_work_capture(&capture, &source, &records);
        let actual = collected_resources::current_request_work(&capture).unwrap();
        assert_eq!(serde_json::to_value(&actual.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(actual.context.source, source);
        // Checked statement identity remains in the internal report. Independently sampled cache handles do not.
        for private in ["private-current-request-secret", "0xCCDD", "0xAABB"] {
            assert!(!serde_json::to_string(&actual.report).unwrap().contains(private), "{private}");
        }
        if records.is_empty() {
            assert_eq!(actual.report.source_state, SourceState::Partial);
            assert_eq!(actual.report.membership, FocusedRequestMembership::NotObserved);
        }
    }
}
