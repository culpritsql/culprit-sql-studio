fn fixture_route(id: &str) -> crate::LocalCaptureRoute<'_> {
    crate::LocalCaptureRoute {
        id,
        generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION,
    }
}
use super::*;
use crate::capture_fixtures::queries::{query_runtime_fragments_for, query_wait_fragments_for};
use crate::{
    LocalCaptureAnalysisKind, LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, OutboxCaptureReader,
};
use culprit_core::{ResolvedSnapshot, telemetry::*};
use culprit_model::{Roster, coverage::SourceState, limits::OperationGuard};
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
use culprit_portable_roster::engine_ids;
// These independently scoped replay fixtures have no public scan selection. Keep the synthetic
// history registrations here so production cannot use them to bypass journal authentication.
const WAIT_HISTORY: RegisteredRead<CapturedQueryHistoryRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| {
        culprit_core::analysis::query_wait_fragments::explain(read)?;
        read.is_valid().then_some(()).ok_or_else(|| DeliveryProblem::InvalidContract.error())
    },
    append: |snapshot, read| {
        mssql::retain_unchanged(
            snapshot,
            RecordedQueryHistoryRead::Captured { read },
            culprit_core::facts::mssql::query_wait_fragments,
            culprit_core::facts::mssql::set_query_wait_fragments,
        )
    },
};
const RUNTIME_HISTORY: RegisteredRead<CapturedQueryHistoryRead> = RegisteredRead {
    engine: engine_ids::MSSQL,
    validate: |read, _| {
        culprit_core::analysis::query_runtime_fragments::explain(read)?;
        read.is_valid().then_some(()).ok_or_else(|| DeliveryProblem::InvalidContract.error())
    },
    append: |snapshot, read| {
        mssql::retain_unchanged(
            snapshot,
            RecordedQueryHistoryRead::Captured { read },
            culprit_core::facts::mssql::runtime_fragments,
            culprit_core::facts::mssql::set_runtime_fragments,
        )
    },
};

async fn original(engine: culprit_model::EngineId) -> Box<CapturedQueryHistoryRead> {
    let (source, rows) = query_wait_fragments_for(engine);
    let fixture = LocalCaptureFixture::query_history(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::QueryWaitFragments,
            operation: guard.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::QueryWaitFragments(value) = result else { panic!() };
    Box::new(value.read().clone())
}
fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json"))).unwrap()
}

fn replay_roster() -> Roster {
    // Admitting both engines must not allow a capture from one to enter the other’s saved scan.
    culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap()
}

#[tokio::test]
async fn a_saved_sql_server_scan_rejects_an_independently_admitted_postgres_wait_history() {
    let roster = replay_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let mut draft = snapshot();
    let foreign = original(engine_ids::POSTGRES).await;
    assert!(foreign.is_valid());
    WAIT_HISTORY.admit(owner, foreign).unwrap().attach(&mut draft).unwrap();
    assert!(ResolvedSnapshot::open(&draft, &roster, owner).is_err());
    assert!(serde_json::from_slice::<Snapshot>(&serde_json::to_vec(&draft).unwrap()).is_err());
}

#[tokio::test]
async fn saved_wait_original_replays_with_original_database_interval_and_fragments_after_route_drift() {
    let roster = replay_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let read = original(engine_ids::MSSQL).await;
    let expected = read.description.clone();
    let mut snapshot = snapshot();
    snapshot.identity = None;
    WAIT_HISTORY.admit(owner, read.clone()).unwrap().attach(&mut snapshot).unwrap();
    WAIT_HISTORY.admit(owner, read).unwrap().attach(&mut snapshot).unwrap();
    let saved: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let report = culprit_core::analysis::analyze_admitted(saved, &[], &roster, owner).unwrap();
    let waits = report.sections.query_wait_fragments().unwrap();
    assert_eq!(waits.description.as_deref(), Some(&expected));
    assert_eq!(waits.entries.len(), 2);
    assert_eq!(
        waits.description.as_ref().unwrap().query_history().unwrap().interval.native_id,
        expected.query_history().unwrap().interval.native_id
    );
    assert!(
        report
            .snapshot
            .workload
            .as_ref()
            .unwrap()
            .queries
            .iter()
            .all(|query| query.waits.iter().all(|wait| wait.wait_type.as_deref() != Some("native-page-io")))
    );
}
#[tokio::test]
async fn conflicting_selected_originals_refuse_and_sharing_withdraws_native_history_as_one_indivisible_input() {
    let roster = replay_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let read = original(engine_ids::MSSQL).await;
    let mut snapshot = snapshot();
    WAIT_HISTORY.admit(owner, read.clone()).unwrap().attach(&mut snapshot).unwrap();
    let second = original(engine_ids::MSSQL).await;
    assert_ne!(read.read.capture, second.read.capture);
    assert!(WAIT_HISTORY.admit(owner, second).unwrap().attach(&mut snapshot).is_err());
    let shared =
        culprit_core::redact::redact_snapshot_in(&ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap()).unwrap();
    assert!(matches!(
        culprit_core::facts::mssql::query_wait_fragments(&shared),
        Some(RecordedQueryHistoryRead::Unavailable { .. })
    ));
    let replay = culprit_core::analysis::analyze_admitted(
        serde_json::from_slice(&serde_json::to_vec(&shared).unwrap()).unwrap(),
        &[],
        &roster,
        owner,
    )
    .unwrap();
    let report = replay.sections.query_wait_fragments().unwrap();
    assert_eq!(report.source_state, SourceState::Unavailable);
    assert!(report.read.is_none() && report.description.is_none() && report.entries.is_empty());
    let twice =
        culprit_core::redact::redact_snapshot_in(&ResolvedSnapshot::open(&shared, &roster, owner).unwrap()).unwrap();
    assert_eq!(
        culprit_core::facts::mssql::query_wait_fragments(&twice),
        culprit_core::facts::mssql::query_wait_fragments(&shared)
    );
}

async fn runtime_original() -> Box<CapturedQueryHistoryRead> {
    let (source, rows) = query_runtime_fragments_for(engine_ids::MSSQL, true);
    let fixture = LocalCaptureFixture::query_history(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let value = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::RuntimeFragments,
            operation: guard.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::RuntimeFragments(value) = value else { panic!() };
    Box::new(value.read().clone())
}
#[tokio::test]
async fn saved_runtime_and_wait_originals_coexist_with_independent_capture_clocks_and_share_withdrawal() {
    let roster = replay_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let runtime = runtime_original().await;
    let waits = original(engine_ids::MSSQL).await;
    assert_ne!(runtime.read.capture, waits.read.capture);
    let runtime_source = runtime.description.clone();
    let wait_source = waits.description.clone();
    let runtime_bounds = (runtime.collected_from.clone(), runtime.collected_until.clone());
    let wait_bounds = (waits.collected_from.clone(), waits.collected_until.clone());
    let mut snapshot = snapshot();
    snapshot.identity = None;
    RUNTIME_HISTORY.admit(owner, runtime.clone()).unwrap().attach(&mut snapshot).unwrap();
    WAIT_HISTORY.admit(owner, waits.clone()).unwrap().attach(&mut snapshot).unwrap();
    assert!(RUNTIME_HISTORY.admit(owner, waits).is_err());
    assert!(WAIT_HISTORY.admit(owner, runtime.clone()).is_err());
    let replay = culprit_core::analysis::analyze_admitted(
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap(),
        &[],
        &roster,
        owner,
    )
    .unwrap();
    let native = replay.sections.runtime_fragments().unwrap();
    let native_wait = replay.sections.query_wait_fragments().unwrap();
    assert_eq!(native.description.as_deref(), Some(&runtime_source));
    assert_eq!(native_wait.description.as_deref(), Some(&wait_source));
    assert_eq!(
        (native.collected_from.as_ref(), native.collected_until.as_ref()),
        (Some(&runtime_bounds.0), Some(&runtime_bounds.1))
    );
    assert_eq!(
        (native_wait.collected_from.as_ref(), native_wait.collected_until.as_ref()),
        (Some(&wait_bounds.0), Some(&wait_bounds.1))
    );
    assert_eq!(native.entries.len(), 2);
    assert!(!native_wait.entries.is_empty());
    let shared =
        culprit_core::redact::redact_snapshot_in(&ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap()).unwrap();
    let shared = culprit_core::analysis::analyze_admitted(shared, &[], &roster, owner).unwrap();
    for (state, empty, original) in [
        (
            shared.sections.runtime_fragments().unwrap().source_state,
            shared.sections.runtime_fragments().unwrap().entries.is_empty(),
            shared.sections.runtime_fragments().unwrap().read.is_none(),
        ),
        (
            shared.sections.query_wait_fragments().unwrap().source_state,
            shared.sections.query_wait_fragments().unwrap().entries.is_empty(),
            shared.sections.query_wait_fragments().unwrap().read.is_none(),
        ),
    ] {
        assert_eq!(state, SourceState::Unavailable);
        assert!(empty && original);
    }
}
