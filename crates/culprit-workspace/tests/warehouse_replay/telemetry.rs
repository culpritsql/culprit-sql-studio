use super::*;
use crate::capture_fixtures::own_reports;
use culprit_core::retained_synthesis::collected_resources::{
    ReportCompanions, engine_report_in, engine_report_with_in,
};
use culprit_model::{MeasurementScope, time::ResetMarker};
use culprit_protocol::wait_semantics::WaitCounterObservation;

use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_protocol::WindowMemoryGrantKind;
use std::{collections::BTreeMap, sync::Arc};
use tokio_util::sync::CancellationToken;

async fn read_capture(
    source: culprit_core::telemetry::CollectionDescription,
    rows: Vec<culprit_core::telemetry::TelemetryRecord>,
    sequence: u64,
    families: &[EvidenceFamily],
) -> EvidenceCapture {
    let fixture = crate::capture_fixtures::ReadOnlyFixture::capture_at(
        source,
        rows,
        sequence,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let reader = EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport())));
    let service = EvidenceService::from_test_reader(
        Arc::new(culprit_portable_roster::builtin_roster()),
        fixture.contract.clone(),
        fixture.transport(),
        reader,
    );
    let request = EvidenceRequest {
        range_id: fixture.manifest.range_id.clone(),
        families: families.to_vec(),
        budget: EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
    };
    service.read(&request, &CancellationToken::new()).await.unwrap()
}

#[tokio::test]
async fn activity_window_counts_one_session_for_two_concurrent_requests_but_keeps_both_timings() {
    let (source, mut rows) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
    let mut second = rows[0].activity_observation().unwrap().clone();
    second.key.request.as_mut().unwrap().id = "1".into();
    second.elapsed_ms = Some(culprit_model::Counter::new(5));
    second.wait.as_mut().unwrap().elapsed_ms = Some(culprit_model::Counter::new(u64::MAX));
    rows[1] = second.into();
    let capture = read_capture(source, rows, 970_010, &[EvidenceFamily::ActivityObservations]).await;
    let roster = culprit_portable_roster::builtin_roster();
    let telemetry = EvidenceService::project_telemetry_for_test(&[&capture], &roster).unwrap().unwrap();
    let [point] = telemetry.activity.as_slice() else { panic!("expected one activity capture") };
    assert_eq!(point.active_sessions, 1);
    assert_eq!(point.blocked_sessions, 1);
    assert_eq!(point.waiting_on_lock_sessions, 1);
    assert_eq!(point.idle_in_transaction_sessions, 1);
    assert_eq!(point.max_elapsed_ms, Some(9_007_199_254_740_993));
    assert_eq!(point.max_wait_ms, Some(u64::MAX));
    assert_eq!(point.max_transaction_age_ms, Some(u64::MAX));
}

#[tokio::test]
async fn window_blocking_refuses_an_excluded_capture_before_projecting_activity() {
    let (source, rows) =
        crate::capture_fixtures::blocking::blocking_evidence(crate::capture_fixtures::blocking::BlockingCase::Matched);
    let id = source.target.engine();
    let capture = read_capture(source, rows, 970_009, &[EvidenceFamily::ActivityObservations]).await;
    let full = culprit_portable_roster::builtin_roster();
    let projected = EvidenceService::project_telemetry_for_test(&[&capture], &full).unwrap().unwrap();
    let blocking = projected.activity[0].blocking.as_ref().unwrap();
    assert_eq!(blocking.context.target.engine(), id);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let expected = roster.require(&id).unwrap_err();
    let error = EvidenceService::project_telemetry_for_test(&[&capture], &roster).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
}

async fn wait_capture<'a>(
    sequence: u64,
    from: &str,
    until: &str,
    values: impl IntoIterator<Item = (&'a str, u64, u64)>,
) -> EvidenceCapture {
    use culprit_core::telemetry::SourceObservation;
    use culprit_model::coverage::StateSourceCoverage;
    let (mut source, _) = crate::capture_fixtures::resource_io::rbio_wait_evidence();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    let owner = crate::fixture_admission::fixture_engine(source.target.engine());
    let waits = culprit_core::own_policies(&owner.id()).wait_rules;
    let rows = values
        .into_iter()
        .map(|(name, total_ms, max_ms)| {
            TelemetryRecord::WaitCounter(WaitCounterObservation {
                source: culprit_core::source_id::WAITS.into(),
                scope: MeasurementScope::Database,
                wait_type: name.into(),
                mechanism: waits.mechanism(name),
                reset: ResetMarker::Generation("shared-generation".into()),
                wait_time_ms: culprit_model::Counter::new(total_ms),
                waiting_tasks_count: culprit_model::Counter::new(2),
                signal_wait_time_ms: culprit_model::Counter::new(1),
                max_wait_time_ms: culprit_model::Counter::new(max_ms),
            })
        })
        .collect::<Vec<_>>();
    snapshot.observed_from = from.into();
    snapshot.observed_until = until.into();
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::collected(culprit_core::source_id::WAITS.into(), snapshot.records)];
    read_capture(source, rows, sequence, &[EvidenceFamily::WaitCounterSamples]).await
}

#[tokio::test]
async fn sql_server_wait_deltas_keep_the_scan_categories() {
    let expected = BTreeMap::from([
        ("ASYNC_NETWORK_IO", "Network"),
        ("BMPBUILD", "Parallelism"),
        ("CMEMTHREAD_FUTURE", "Other"),
        ("CXSYNC_CONSUMER", "Parallelism"),
        ("EXCHANGE", "Parallelism"),
        ("HADR_SYNC_COMMIT", "Log"),
        ("HTREPARTITION", "Parallelism"),
        ("HTTP_ENDPOINT_COLLCREATE", "Other"),
        ("HTTP_ENUMERATION", "Other"),
        ("HTTP_START", "Other"),
        ("HTTP_STORAGE_CONNECTION", "Other"),
        ("LOG_RATE_GOVERNOR", "Log Governance"),
        ("NET_WAITFOR_PACKET", "Network"),
        ("POOL_LOG_RATE_GOVERNOR", "Log Governance"),
        ("RBIO_RG_STORAGE", "Log Governance"),
        ("RESOURCE_GOVERNOR_IDLE", "CPU"),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", "Compilation"),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE_FUTURE", "Memory"),
        ("UNKNOWN_WAIT", "Other"),
        ("WAIT_ON_SYNC_STATISTICS_REFRESH", "Compilation"),
    ]);
    let mut captures = Vec::new();
    for (sequence, observed_at, total_ms) in
        [(970_007, "2020-01-01T12:00:00.1Z", 10), (970_008, "2020-01-01T12:00:00.2Z", 15)]
    {
        captures.push(
            wait_capture(sequence, observed_at, observed_at, expected.keys().map(|&name| (name, total_ms, 8))).await,
        );
    }
    let telemetry = EvidenceService::project_telemetry_for_test(
        &captures.iter().collect::<Vec<_>>(),
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap()
    .unwrap();
    let [interval] = telemetry.wait_intervals.as_slice() else { panic!("expected one wait interval") };
    assert_eq!(interval.waits.len(), expected.len());
    let actual: BTreeMap<_, _> = interval
        .waits
        .iter()
        .map(|wait| {
            assert_eq!(wait.wait_ms, 5.0);
            (wait.wait_type.as_deref().unwrap(), wait.category.as_str())
        })
        .collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn retained_wait_deltas_require_a_later_observation_end_even_at_one_nanosecond() {
    let before = "2020-01-01T12:00:00.1Z";
    let at = "2020-01-01T12:00:00.2Z";
    let next = "2020-01-01T12:00:00.200000001Z";
    let first = wait_capture(970_411, before, at, [("ASYNC_NETWORK_IO", 10, 8)]).await;
    let equal = wait_capture(970_412, at, at, [("ASYNC_NETWORK_IO", 15, 8)]).await;
    let later = wait_capture(970_413, next, next, [("ASYNC_NETWORK_IO", 15, 8)]).await;
    let roster = culprit_portable_roster::builtin_roster();
    let positive = EvidenceService::project_telemetry_for_test(&[&later, &first], &roster).unwrap().unwrap();
    let [interval] = positive.wait_intervals.as_slice() else { panic!("expected an exact positive interval") };
    assert_eq!(interval.waits[0].wait_ms, 5.0);
    assert_eq!(interval.until.as_str(), next);
    let unmeasured = EvidenceService::project_telemetry_for_test(&[&first, &equal], &roster).unwrap();
    assert!(unmeasured.is_none_or(|report| report.wait_intervals.is_empty()));
}

#[tokio::test]
async fn retained_wait_deltas_reject_a_decrease_in_the_native_maximum() {
    let before = "2020-01-01T12:00:00.1Z";
    let after = "2020-01-01T12:00:00.2Z";
    let first = wait_capture(970_414, before, before, [("ASYNC_NETWORK_IO", 10, 8)]).await;
    let reset = wait_capture(970_415, after, after, [("ASYNC_NETWORK_IO", 15, 7)]).await;
    let result =
        EvidenceService::project_telemetry_for_test(&[&first, &reset], &culprit_portable_roster::builtin_roster())
            .unwrap();
    assert!(result.is_none_or(|report| report.wait_intervals.is_empty()));
}

#[tokio::test]
async fn retained_wait_deltas_rank_native_integers_before_display_rounding() {
    let before = "2020-01-01T12:00:00.1Z";
    let after = "2020-01-01T12:00:00.2Z";
    let names: Vec<_> = (0..33).map(|id| format!("TYPE_{id:02}")).collect();
    let first = wait_capture(970_416, before, before, names.iter().map(|name| (name.as_str(), 10, 8))).await;
    let values = names.iter().enumerate().map(|(id, name)| {
        let delta = (1_u64 << 53)
            + match id {
                31 => 0,
                32 => 1,
                _ => 32,
            };
        (name.as_str(), 10 + delta, 8)
    });
    let second = wait_capture(970_417, after, after, values).await;
    let answer =
        EvidenceService::project_telemetry_for_test(&[&second, &first], &culprit_portable_roster::builtin_roster())
            .unwrap()
            .unwrap();
    let [interval] = answer.wait_intervals.as_slice() else { panic!("expected one interval") };
    assert_eq!(interval.waits.len(), 32);
    let shown = |name| interval.waits.iter().any(|row| row.wait_type.as_deref() == Some(name));
    assert!(shown("TYPE_32"));
    assert!(!shown("TYPE_31"));
}

#[tokio::test]
async fn a_plain_storage_report_never_claims_an_unrelated_original() {
    use culprit_model::{ErrorDetail, Roster, error_detail::DeliveryProblem};
    let (source, rows) =
        crate::capture_fixtures::storage::storage_evidence(crate::capture_fixtures::storage::StorageCase::FileCensus);
    let current = read_capture(source.clone(), rows.clone(), 971_001, &[EvidenceFamily::OperationalSamples]).await;
    let other = read_capture(source, rows, 971_002, &[EvidenceFamily::OperationalSamples]).await;
    let roster = culprit_portable_roster::builtin_roster();
    let replay = |inputs, roster: &Roster| engine_report_with_in(&current, inputs, roster, own_reports::storage::KIND);
    let report = replay(ReportCompanions::default(), &roster).unwrap();
    assert!(report.activity_context.is_none());
    assert!(report.baseline_context.is_none());
    assert!(report.definition_context.is_none());
    let missing = Roster::new([], &[]).unwrap();
    for unrelated in [
        ReportCompanions { activity: Some(&other), ..Default::default() },
        ReportCompanions { baseline: Some(&other), ..Default::default() },
        ReportCompanions { query_definitions: Some(&other), ..Default::default() },
        ReportCompanions { object_definitions: Some(&other), ..Default::default() },
    ] {
        for engines in [&roster, &missing] {
            let refused = replay(unrelated, engines).expect_err("undeclared input must be rejected before admission");
            assert_eq!(refused.detail, Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
        }
    }
}

#[tokio::test]
async fn a_window_uses_only_an_unambiguous_spill_definition_from_the_same_member() {
    use crate::capture_fixtures::completed_spills::completed_spill_evidence_cases;
    use culprit_mssql_portable::reports::statements::CompletedSpillStatementBinding;
    let case = |name| completed_spill_evidence_cases().into_iter().find(|case| case.name == name).unwrap();
    let recorded = case("recorded_spills");
    let runtime =
        read_capture(recorded.runtime.0, recorded.runtime.1, 971_010, &[EvidenceFamily::OperationalSamples]).await;
    let (source, rows) = recorded.definitions.unwrap();
    let chosen = read_capture(source.clone(), rows.clone(), 971_011, &[EvidenceFamily::ObjectDefinitions]).await;
    let tied = read_capture(source, rows, 971_012, &[EvidenceFamily::ObjectDefinitions]).await;
    let (source, rows) = case("foreign_member").definitions.unwrap();
    let foreign = read_capture(source, rows, 971_013, &[EvidenceFamily::ObjectDefinitions]).await;
    let roster = culprit_portable_roster::builtin_roster();
    let binding = |captures: &[&EvidenceCapture]| {
        let projected = EvidenceService::project_telemetry_for_test(captures, &roster).unwrap().unwrap();
        let spill = projected
            .engine_reports
            .iter()
            .find(|entry| entry.report.kind() == own_reports::completed_spills::KIND)
            .unwrap();
        own_reports::completed_spills::only(&spill.report).entries[0].statement_binding
    };
    for captures in [[&runtime, &foreign, &chosen], [&chosen, &runtime, &foreign]] {
        assert_eq!(binding(&captures), CompletedSpillStatementBinding::Matched);
    }
    for captures in [[&runtime, &chosen, &tied], [&tied, &chosen, &runtime]] {
        assert_eq!(binding(&captures), CompletedSpillStatementBinding::NotRequested);
    }
    assert_eq!(binding(&[&runtime, &foreign]), CompletedSpillStatementBinding::NotRequested);
}

#[tokio::test]
async fn operational_window_telemetry_projects_storage_clerks_grants_spills_and_jobs() {
    let (storage_src, storage_rows) =
        crate::capture_fixtures::storage::storage_evidence(crate::capture_fixtures::storage::StorageCase::FileCensus);
    let storage_cap = read_capture(storage_src, storage_rows, 970_001, &[EvidenceFamily::OperationalSamples]).await;

    let (clerk_src, clerk_rows) = crate::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(
        crate::capture_fixtures::memory_clerks::MemoryClerkCase::Exact,
    );
    let clerk_cap = read_capture(clerk_src, clerk_rows, 970_002, &[EvidenceFamily::OperationalSamples]).await;

    let (grant_src, grant_rows) = crate::capture_fixtures::request_memory::request_memory_evidence_cases().remove(0);
    let grant_cap = read_capture(grant_src, grant_rows, 970_003, &[EvidenceFamily::OperationalSamples]).await;

    let spill_case = crate::capture_fixtures::completed_spills::completed_spill_evidence_cases()
        .into_iter()
        .find(|c| c.name == "recorded_spills")
        .expect("recorded_spills fixture");
    let spill_cap =
        read_capture(spill_case.runtime.0, spill_case.runtime.1, 970_004, &[EvidenceFamily::OperationalSamples]).await;
    let defs = spill_case.definitions.expect("definitions fixture");
    let defs_cap = read_capture(defs.0, defs.1, 970_005, &[EvidenceFamily::ObjectDefinitions]).await;

    let (jobs_src, jobs_rows) = crate::capture_fixtures::jobs::jobs_evidence_cases().remove(0);
    let jobs_cap = read_capture(jobs_src, jobs_rows, 970_006, &[EvidenceFamily::OperationalSamples]).await;

    let refs = [&storage_cap, &clerk_cap, &grant_cap, &spill_cap, &defs_cap, &jobs_cap];
    let projected = EvidenceService::project_telemetry_for_test(&refs, &culprit_portable_roster::builtin_roster())
        .expect("projection ok")
        .expect("non-empty telemetry");

    // The window says of a capture what the archive says of it alone.
    assert_eq!(projected.engine_reports.len(), 3);
    for (kind, capture) in [(own_reports::storage::KIND, &storage_cap), (own_reports::memory_clerks::KIND, &clerk_cap)]
    {
        let listed = projected.engine_reports.iter().find(|listed| listed.report.kind() == kind).unwrap();
        let alone = engine_report_in(capture, &culprit_portable_roster::builtin_roster(), kind).unwrap().report;
        assert_eq!(serde_json::to_value(&listed.report).unwrap(), serde_json::to_value(&alone).unwrap());
        assert!(listed.read_complete);
        match kind == own_reports::storage::KIND {
            true => assert!(own_reports::storage::only(&alone).file_summary.is_some()),
            false => assert!(!own_reports::labels(&alone).body.entries.is_empty()),
        }
    }
    let listed_spills = projected
        .engine_reports
        .iter()
        .find(|listed| listed.report.kind() == own_reports::completed_spills::KIND)
        .unwrap();
    let alone_spills = engine_report_with_in(
        &spill_cap,
        ReportCompanions { object_definitions: Some(&defs_cap), ..Default::default() },
        &culprit_portable_roster::builtin_roster(),
        own_reports::completed_spills::KIND,
    )
    .unwrap()
    .report;
    assert_eq!(serde_json::to_value(&listed_spills.report).unwrap(), serde_json::to_value(&alone_spills).unwrap());
    assert!(!own_reports::completed_spills::only(&listed_spills.report).entries.is_empty());
    assert_eq!(projected.memory_grants.len(), 1);
    assert_eq!(projected.memory_grants[0].kind, WindowMemoryGrantKind::RequestGrants);
    assert_eq!(projected.jobs.len(), 1);
}
