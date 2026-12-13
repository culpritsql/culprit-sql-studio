use super::*;
use culprit_model::{MeasurementScope, coverage::StateSourceCoverage, time::ResetMarker};
use culprit_protocol::wait_semantics::WaitCounterObservation;

use culprit_core::{telemetry::*, *};
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_read::cancellation::CollectionCancellation;
use std::{collections::BTreeMap, sync::Arc};

async fn read_capture(
    source: culprit_core::telemetry::CollectionDescription,
    rows: Vec<culprit_core::telemetry::TelemetryRecord>,
    sequence: u64,
    families: &[EvidenceFamily],
) -> EvidenceCapture {
    let fixture = culprit_workspace::capture_fixtures::ReadOnlyFixture::capture_at(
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
    service.read(&request, &CollectionCancellation::default()).await.unwrap()
}

#[tokio::test]
async fn window_blocking_refuses_an_excluded_capture_before_projecting_activity() {
    let (source, rows) = culprit_workspace::capture_fixtures::blocking::blocking_evidence(
        culprit_workspace::capture_fixtures::blocking::BlockingCase::Matched,
    );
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

#[tokio::test]
async fn sql_server_wait_deltas_keep_the_scan_categories() {
    use culprit_core::telemetry::SourceObservation;
    use culprit_model::coverage::StateSourceCoverage;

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
        ("LOG_RATE_GOVERNOR", "Log"),
        ("NET_WAITFOR_PACKET", "Network"),
        ("POOL_LOG_RATE_GOVERNOR", "Log"),
        ("RBIO_RG_STORAGE", "Log Governance"),
        ("RESOURCE_GOVERNOR_IDLE", "CPU"),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", "Compilation"),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE_FUTURE", "Memory"),
        ("UNKNOWN_WAIT", "Other"),
        ("WAIT_ON_SYNC_STATISTICS_REFRESH", "Compilation"),
    ]);
    let mut captures = Vec::new();
    for (sequence, observed_at, total_ms) in
        [(970_007, "2020-01-01T12:00:00.1Z", "10"), (970_008, "2020-01-01T12:00:00.2Z", "15")]
    {
        let (mut source, _) = culprit_workspace::capture_fixtures::resource_io::rbio_wait_evidence();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
        snapshot.observed_from = observed_at.into();
        snapshot.observed_until = observed_at.into();
        snapshot.records = expected.len() as u32;
        snapshot.sources =
            vec![StateSourceCoverage::collected(culprit_core::source_id::WAITS.into(), snapshot.records)];
        let rows = expected
            .keys()
            .map(|&name| {
                TelemetryRecord::WaitCounter(WaitCounterObservation {
                    source: culprit_core::source_id::WAITS.into(),
                    scope: MeasurementScope::Database,
                    wait_type: name.into(),
                    mechanism: culprit_core::native_spec(
                        culprit_portable_roster::builtin_roster()
                            .require(&culprit_portable_roster::engine_ids::MSSQL)
                            .unwrap(),
                    )
                    .native_wait_mechanism(name),
                    reset: ResetMarker::Generation("shared-generation".into()),
                    wait_time_ms: total_ms.into(),
                    waiting_tasks_count: "2".into(),
                    signal_wait_time_ms: "1".into(),
                    max_wait_time_ms: "8".into(),
                })
            })
            .collect();
        captures.push(read_capture(source, rows, sequence, &[EvidenceFamily::WaitCounterSamples]).await);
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
async fn operational_window_telemetry_projects_storage_clerks_grants_spills_and_jobs() {
    let (storage_src, storage_rows) = culprit_workspace::capture_fixtures::storage::storage_evidence(
        culprit_workspace::capture_fixtures::storage::StorageCase::FileCensus,
    );
    let storage_cap = read_capture(storage_src, storage_rows, 970_001, &[EvidenceFamily::OperationalSamples]).await;

    let (clerk_src, clerk_rows) = culprit_workspace::capture_fixtures::memory_clerks::instance_memory_clerk_evidence(
        culprit_workspace::capture_fixtures::memory_clerks::MemoryClerkCase::Exact,
    );
    let clerk_cap = read_capture(clerk_src, clerk_rows, 970_002, &[EvidenceFamily::OperationalSamples]).await;

    let (grant_src, grant_rows) =
        culprit_workspace::capture_fixtures::request_memory::request_memory_evidence_cases().remove(0);
    let grant_cap = read_capture(grant_src, grant_rows, 970_003, &[EvidenceFamily::OperationalSamples]).await;

    let spill_case = culprit_workspace::capture_fixtures::completed_spills::completed_spill_evidence_cases()
        .into_iter()
        .find(|c| c.name == "recorded_spills")
        .expect("recorded_spills fixture");
    let spill_cap =
        read_capture(spill_case.runtime.0, spill_case.runtime.1, 970_004, &[EvidenceFamily::OperationalSamples]).await;
    let defs = spill_case.definitions.expect("definitions fixture");
    let defs_cap = read_capture(defs.0, defs.1, 970_005, &[EvidenceFamily::ObjectDefinitions]).await;

    let (jobs_src, jobs_rows) = culprit_workspace::capture_fixtures::jobs::jobs_evidence_cases().remove(0);
    let jobs_cap = read_capture(jobs_src, jobs_rows, 970_006, &[EvidenceFamily::OperationalSamples]).await;

    let refs = [&storage_cap, &clerk_cap, &grant_cap, &spill_cap, &defs_cap, &jobs_cap];
    let projected = EvidenceService::project_telemetry_for_test(&refs, &culprit_portable_roster::builtin_roster())
        .expect("projection ok")
        .expect("non-empty telemetry");

    assert_eq!(projected.storage.len(), 1);
    assert!(projected.storage[0].report.file_summary.is_some());
    assert_eq!(projected.memory_clerks.len(), 1);
    assert!(!projected.memory_clerks[0].report.entries.is_empty());
    assert_eq!(projected.memory_grants.len(), 1);
    assert_eq!(projected.memory_grants[0].kind, WindowMemoryGrantKind::RequestGrants);
    assert_eq!(projected.spills.len(), 1);
    assert!(!projected.spills[0].report.entries.is_empty());
    assert_eq!(projected.jobs.len(), 1);
}
