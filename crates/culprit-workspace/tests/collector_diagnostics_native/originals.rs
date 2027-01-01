use super::*;
use crate::capture_fixtures::clickhouse::clickhouse_repeated_failures;
use crate::capture_fixtures::diagnostic_originals::DiagnosticOriginalCase as Case;
use crate::capture_fixtures::diagnostic_originals::{
    diagnostic_original_evidence, ysql_held_row_evidence, ysql_long_wait, ysql_long_wait_row,
    ysql_storage_wait_evidence,
};
use culprit_clickhouse_knowledge::evidence::{ClickHouseObservation, ClickhouseFact};
use culprit_core::ObservationBody;
use culprit_core::facts::EngineFact;
use culprit_core::telemetry::EngineConditionSource;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::{DefinitionPayload, digest},
    time::SourceContinuity,
};
use culprit_mssql::dataset::IncidentFamily;
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    TimescaleMaterialization, TimescaleMaterializationObjective,
};
use culprit_protocol::{
    CollectionTarget, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    SourcePartition,
    blocking::{CaseLink, KnownBy, PollWatch, ShortWaits, SpokenFor, WatchMark},
};
use culprit_yugabyte_knowledge::{
    evidence::{YB_TERMINATED_QUERIES_SOURCE, YsqlTerminationObservation, ysql_operational_source},
    long_waits::{LONG_WAITS_SOURCE, LongWait, NotAsked, WaitedFor, YsqlStorageOperation},
};
use tokio_util::sync::CancellationToken;

fn original_capture(id: &str) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: id.into(),
        revision: Some(CaptureRevision {
            outbox_id: "original-source-observer".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    }
}
fn observe(
    source: &CollectionDescription,
    rows: &[TelemetryRecord],
    previous: Option<&DiagnosticCheckpoint>,
    id: &str,
) -> DiagnosticObservationUpdate {
    observe_knowing(source, rows, previous, &std::collections::BTreeMap::new(), id)
}
/// `known` has the last incident of each recorded trouble, as the collector's queue and the archive have it. The collector
/// leaves out those that its checkpoint still has.
fn observe_knowing(
    source: &CollectionDescription,
    rows: &[TelemetryRecord],
    previous: Option<&DiagnosticCheckpoint>,
    known: &std::collections::BTreeMap<String, DiagnosticEpisode>,
    id: &str,
) -> DiagnosticObservationUpdate {
    let capture = original_capture(id);
    let manifest = digest(id.as_bytes());
    let exports =
        rows.iter().map(|record| ExportedRecord::new(source, &capture, record.clone()).unwrap()).collect::<Vec<_>>();
    let mut positions = std::collections::BTreeMap::new();
    let references = exports
        .iter()
        .map(|row| {
            let position = positions.entry(row.batch_id.as_str()).or_insert(0u32);
            let reference = DiagnosticEvidenceRef::from_export(source, &manifest, row, *position).unwrap();
            *position += 1;
            reference
        })
        .collect::<Vec<_>>();
    let original = exports
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    let parent = DiagnosticCaptureRef {
        capture,
        manifest_sha256: manifest.into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let read = DiagnosticOriginalEvidence::new(source, &parent, &original).unwrap();
    let is_kept = |id: &str| previous.is_some_and(|checkpoint| checkpoint.episodes.iter().any(|kept| kept.id == id));
    let known = read.group_keys().unwrap().into_iter().filter_map(|key| known.get(&key));
    let known: Vec<_> = known.filter(|episode| !is_kept(&episode.id)).cloned().collect();
    observe_diagnostic_original(source, &parent, &original, previous, &known, "2020-01-01T12:01:00Z").unwrap()
}
fn source_at(source: &mut CollectionDescription, second: u32) {
    let from = format!("2020-01-01T12:00:{second:02}Z");
    let until = format!("2020-01-01T12:00:{:02}Z", second + 1);
    match &mut source.observation {
        SourceObservation::Snapshot { snapshot, .. } => {
            snapshot.observed_from = from;
            snapshot.observed_until = until;
        }
        SourceObservation::QueryHistory(history) => {
            let owner = history.acquisition_owner.as_mut().unwrap();
            owner.observed_from = from;
            owner.observed_until = until;
        }
        _ => unreachable!(),
    }
}

/// The query log is asked about one failed query, as ClickHouse's own recipe does it.
fn asks_about_failed_queries() -> DiagnosticPolicies {
    let selector = RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution);
    planning::policies(vec![RecipeDescriptor { selector, ..planning::recipe() }])
}

#[test]
fn qualified_positive_source_conditions_keep_exact_originals_without_creating_a_focus_or_current_owner() {
    for (case, count) in [
        // Both rows are about the same moment.
        (Case::Memory, 1),
        (Case::MemoryPool, 1),
        // Three entries of the same time with the same code, and one without a code.
        (Case::MysqlError, 1),
        (Case::PostgresFailure, 2),
        // A client that gave up once is no incident.
        (Case::MssqlExtendedEvent, 2),
        (Case::MssqlDatabaseExtendedEvent, 2),
        (Case::Cleanup, 1),
        (Case::Temporary, 2),
    ] {
        let (source, rows) = diagnostic_original_evidence(case);
        let original = rows.clone();
        let update = observe(&source, &rows, None, "positive-original");
        assert_eq!(update.revisions.len(), count, "{case:?}");
        assert!(update.focuses.is_empty());
        for revision in &update.revisions {
            let episode = &revision.episode;
            assert!(episode.signal.activity_key().is_none());
            assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
            assert!(episode.issue.is_none(), "policy planning has not run or admitted native work");
            assert!(matches!(episode.report, Some(DiagnosticReport::OriginalObservation { .. })));
            // A read lists the transaction and the space for as long as somebody holds them. What a server wrote into
            // its log is over.
            let expected = match case {
                Case::Cleanup | Case::Temporary => DiagnosticLifecycle::Active,
                _ => DiagnosticLifecycle::Happened,
            };
            assert_eq!(episode.lifecycle, expected, "{case:?}");
            assert_eq!(
                episode.moments.as_ref().map(|moments| moments.times),
                (expected == DiagnosticLifecycle::Happened).then_some(1)
            );
            assert!(episode.recovery.is_none());
            assert!(episode.is_valid());
        }
        assert_eq!(rows, original);
    }
}

#[test]
fn genuine_zero_unknown_usage_native_regular_or_unknown_outcome_and_explicit_negative_session_peers_are_not_incidents()
{
    for case in [
        Case::MemoryEmpty,
        Case::MysqlWarning,
        Case::MssqlRoutineError,
        Case::CleanupEmpty,
        Case::CleanupDenied,
        Case::TemporaryZero,
        Case::TemporaryUnknown,
        Case::TemporaryNegativePeer,
        // The hours of the statement decide about its failures.
        Case::HistoryException,
        Case::HistoryAborted,
        Case::HistoryRegular,
        Case::HistoryUnknown,
        Case::HistoryZero,
    ] {
        let (source, rows) = diagnostic_original_evidence(case);
        let update = observe(&source, &rows, None, "negative-original");
        assert!(update.revisions.is_empty(), "{case:?}");
        assert!(update.checkpoint.episodes.is_empty(), "{case:?}");
        assert!(update.focuses.is_empty());
    }
}

#[test]
fn only_an_explicit_complete_same_native_cleanup_boundary_negative_resolves_and_keeps_the_original_revision() {
    let (source, rows) = diagnostic_original_evidence(Case::Cleanup);
    let first = observe(&source, &rows, None, "protected-boundary");
    assert_eq!(first.checkpoint.episodes.len(), 1);
    for case in [Case::CleanupDenied, Case::CleanupPartial] {
        let (mut next, rows) = diagnostic_original_evidence(case);
        source_at(&mut next, 2);
        let uncertain = observe(&next, &rows, Some(&first.checkpoint), "incomplete-boundary");
        assert_eq!(uncertain.checkpoint.episodes.len(), 1);
        assert!(uncertain.checkpoint.episodes[0].recovery.is_none());
    }
    let (mut next, rows) = diagnostic_original_evidence(Case::CleanupEmpty);
    source_at(&mut next, 4);
    let recovered = observe(&next, &rows, Some(&first.checkpoint), "confirmed-no-boundary");
    assert_eq!(recovered.checkpoint.episodes.len(), 1, "local planning still owns its pending answer");
    let [revision] = recovered.revisions.as_slice() else { panic!() };
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(revision.episode.first, first.checkpoint.episodes[0].first);
    assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(revision.episode.matches_recovery_header(
        revision.episode.recovery.as_ref().unwrap(),
        &next,
        &recovered.checkpoint.input,
        None
    ));
}

/// SQL Server names the tasks in no order, so a cut list doesn't say who isn't in it.
#[test]
fn a_task_that_is_missing_from_a_cut_list_can_still_fill_tempdb() {
    let (source, rows) = diagnostic_original_evidence(Case::Temporary);
    let first = observe(&source, &rows, None, "both-tasks");
    assert_eq!(first.checkpoint.episodes.len(), 2);
    for (is_whole, over) in [(false, 0), (true, 2)] {
        let mut next = source.clone();
        source_at(&mut next, 2);
        let SourceObservation::Snapshot { snapshot, .. } = &mut next.observation else { unreachable!() };
        snapshot.records = 0;
        for list in &mut snapshot.sources {
            *list = StateSourceCoverage::observed(list.source.clone(), 0, is_whole);
        }
        let update = observe(&next, &[], Some(&first.checkpoint), "neither-task");
        let lifecycles = update.revisions.iter().map(|revision| revision.episode.lifecycle);
        let resolved = lifecycles.filter(|lifecycle| *lifecycle == DiagnosticLifecycle::Resolved);
        assert_eq!(resolved.count(), over, "the whole list: {is_whole}");
    }
}

#[test]
fn missing_native_member_historical_namespace_and_changed_process_never_borrow_current_identity_or_resolve_old_evidence()
 {
    let (mut unqualified, _) = diagnostic_original_evidence(Case::Memory);
    unqualified.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert!(diagnostic_original_source_kind(&unqualified).is_none());
    let (history, _) = diagnostic_original_evidence(Case::HistoryMissingNamespace);
    assert!(diagnostic_original_source_kind(&history).is_none());
    let (source, rows) = diagnostic_original_evidence(Case::Cleanup);
    let first = observe(&source, &rows, None, "before-native-reset");
    let (mut reset, rows) = diagnostic_original_evidence(Case::CleanupEmpty);
    source_at(&mut reset, 2);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut reset.partition else { unreachable!() };
    *epoch = Some(digest(b"different native process"));
    let after = observe(&reset, &rows, Some(&first.checkpoint), "after-native-reset");
    assert_eq!(after.checkpoint.episodes.len(), 1);
    assert!(after.checkpoint.episodes[0].recovery.is_none());
}

#[tokio::test]
async fn actual_original_queue_commits_classified_facts_once_and_preserves_resolved_history_after_restart_without_source_work()
 {
    let mut harness = Harness::new().await;
    let (source, records) = diagnostic_original_evidence(Case::Cleanup);
    let identity = harness.capture(Frame { source, records }).await;
    assert_eq!(harness.work(1).await, 1);
    let first = harness.checkpoint().await.episodes.remove(0);
    assert!(matches!(first.signal, DiagnosticSignal::OriginalObservation { .. }));
    let (mut source, records) = diagnostic_original_evidence(Case::CleanupEmpty);
    source_at(&mut source, 2);
    let later = harness.capture(Frame { source, records }).await;
    assert_eq!(harness.work(1).await, 1);
    assert!(harness.checkpoint().await.episodes.is_empty());
    let revisions = harness.revisions(&later).await;
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(revisions[0].episode.first, first.first);
    assert_eq!(harness.work(1).await, 0);
    let original_evidence = harness.outbox.diagnostic_evidence(&first.first).await.unwrap();
    drop(harness.outbox);
    let mut reopened = Outbox::open(capture_admission(), &harness.path).unwrap();
    assert_eq!(reopened.recover().await.unwrap().source_debts, 0);
    assert_eq!(reopened.diagnostic_evidence(&first.first).await.unwrap(), original_evidence);
    assert_eq!(analyze_pending(&mut reopened, &harness.policies, &CancellationToken::new(), 1, None).await.unwrap(), 0);
    let checkpoints = reopened.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    assert!(checkpoints.checkpoints[0].episodes.is_empty());
    let original = reopened.diagnostic_input(&identity.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert_eq!(original.parent.capture, identity);
    assert_eq!(harness.calls.counts(), [2, 2, 2, 2]);
}

#[tokio::test]
async fn actual_queue_reconciles_repeated_memory_and_history_sources_and_healthy_negatives_with_no_native_reopen() {
    let (mut failed, failures) = clickhouse_repeated_failures(&[941_122]);
    source_at(&mut failed, 0);
    let evidence = [
        (diagnostic_original_evidence(Case::Memory), 1, false),
        (diagnostic_original_evidence(Case::MemoryPool), 1, false),
        ((failed, failures), 1, true),
    ];
    for ((source, records), expected, asks) in evidence {
        let mut harness = Harness::new().await;
        if asks {
            harness.policies = asks_about_failed_queries();
        }
        let budget = CollectionBudget { max_queries: 2, ..Default::default() };
        let frame = Frame { source: source.clone(), records: records.clone() };
        let first = harness.capture_with_budget(frame, budget.clone()).await;
        assert_eq!(harness.work(1).await, 1);
        let ongoing = harness.checkpoint().await.episodes;
        assert_eq!(ongoing.len(), if asks { expected } else { 0 });
        assert!(ongoing.iter().all(DiagnosticEpisode::has_owed_question));
        let original = harness.revisions(&first).await.into_iter().map(|revision| revision.episode).collect::<Vec<_>>();
        let mut next = source;
        source_at(&mut next, 2);
        let repeated = harness.capture_with_budget(Frame { source: next, records }, budget).await;
        assert_eq!(harness.work(1).await, 1);
        let ongoing = harness.checkpoint().await.episodes;
        assert_eq!(ongoing.len(), if asks { expected } else { 0 });
        assert!(ongoing.iter().all(DiagnosticEpisode::has_owed_question));
        let repeated_episodes = harness.revisions(&repeated).await;
        // The same moment read once more says nothing new, and the failures of a query can go on.
        assert_eq!(repeated_episodes.len(), if asks { expected } else { 0 });
        for episode in repeated_episodes.into_iter().map(|revision| revision.episode) {
            assert!(original.iter().any(|before| before.id == episode.id && before.first == episode.first));
            assert_eq!(episode.revision.get(), 2);
        }
        assert_eq!(harness.revisions(&first).await.len(), expected);
        assert_eq!(harness.revisions(&repeated).await.len(), if asks { expected } else { 0 });
        assert_eq!(harness.work(1).await, 0);
        assert_eq!(harness.calls.counts(), [2, 2, 2, 2]);
    }
    for case in [Case::TemporaryZero, Case::TemporaryNegativePeer, Case::HistoryRegular] {
        let mut harness = Harness::new().await;
        let (source, records) = diagnostic_original_evidence(case);
        let identity = harness.capture(Frame { source, records }).await;
        assert_eq!(harness.work(1).await, 1);
        assert!(harness.checkpoint().await.episodes.is_empty());
        assert!(harness.revisions(&identity).await.is_empty());
        assert_eq!(harness.calls.counts(), [1, 1, 1, 1]);
    }
}

#[test]
fn an_empty_original_still_requires_the_capture_for_that_source() {
    let (source, rows) = diagnostic_original_evidence(Case::MemoryEmpty);
    assert!(rows.is_empty());
    let mut parent = DiagnosticCaptureRef {
        capture: original_capture("empty-memory"),
        manifest_sha256: digest(b"memory").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    DiagnosticOriginalEvidence::new(&source, &parent, &[]).unwrap();
    parent.source_scope_id = digest(b"another source");
    assert!(DiagnosticOriginalEvidence::new(&source, &parent, &[]).is_err());
}

fn original_fragments() -> (CollectionDescription, Vec<ExportedRecord>, DiagnosticObservationUpdate) {
    let (mut source, rows) = clickhouse_repeated_failures(&[941_122]);
    source_at(&mut source, 0);
    let update = observe(&source, &rows, None, "complete-original-fragments");
    let capture = &update.checkpoint.episodes[0].first.capture;
    let exports = rows.into_iter().map(|row| ExportedRecord::new(&source, capture, row).unwrap()).collect();
    (source, exports, update)
}

#[test]
fn a_reopened_group_preserves_its_source_positions_when_fragments_arrive_in_reverse() {
    let (source, rows, expected) = original_fragments();
    let revision = &expected.revisions[0];
    assert_eq!(revision.inputs.len(), 5);
    let reversed = rows
        .iter()
        .zip(&revision.inputs)
        .rev()
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    let input = revision.episode.first.capture_ref();
    let evidence = DiagnosticOriginalEvidence::new(&source, &input, &reversed).unwrap();
    assert!(evidence.starts_episode(&revision.episode).unwrap());
    assert!(evidence.matches_episode(&revision.episode));
    let reopened = evidence.observe(None, &[], revision.analyzed_at.as_str()).unwrap();
    assert_eq!(reopened.revisions, expected.revisions);
    assert_eq!(reopened.checkpoint, expected.checkpoint);
}

#[test]
fn different_query_fragments_cannot_share_the_same_original_position() {
    let (source, rows, update) = original_fragments();
    let mut references = update.revisions[0].inputs.clone();
    assert_eq!(references.len(), 5);
    assert_eq!(references[0].batch_id, references[1].batch_id);
    assert_ne!(references[0].record_id, references[1].record_id);
    references[1].row_ordinal = references[0].row_ordinal;
    let originals = rows
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    let parent = references[0].capture_ref();
    for row in &originals {
        row.verify(&source, &parent).unwrap();
    }
    assert!(DiagnosticOriginalEvidence::new(&source, &parent, &originals).is_err());
}

#[test]
fn a_source_group_cannot_omit_an_original_fragment_or_borrow_changed_native_values_under_a_receipt() {
    let (source, exports, update) = original_fragments();
    let episode = &update.checkpoint.episodes[0];
    let originals = exports
        .iter()
        .zip(&update.revisions[0].inputs)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    let evidence = DiagnosticOriginalEvidence::new(&source, &episode.first.capture_ref(), &originals).unwrap();
    assert!(evidence.matches_episode(episode));
    assert!(evidence.starts_episode(episode).unwrap());
    let mut wrong_first = episode.clone();
    wrong_first.first = originals[1].reference.clone();
    assert!(!evidence.starts_episode(&wrong_first).unwrap());
    let mut omitted = episode.clone();
    let Some(DiagnosticReport::OriginalObservation { peers, .. }) = &mut omitted.report else { unreachable!() };
    peers.clear();
    assert!(omitted.is_valid(), "individual references remain structurally valid");
    assert!(!evidence.matches_episode(&omitted), "the complete same-input population owns group admission");
    let mut changed = exports;
    let TelemetryRecord::Operational(row) = &mut changed[0].record else { unreachable!() };
    let ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) = &mut row.body else {
        unreachable!()
    };
    let ClickHouseObservation::Failure(failure) = point.as_mut() else { unreachable!() };
    failure.read_rows += 1;
    let originals = changed
        .iter()
        .zip(&update.revisions[0].inputs)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    assert!(DiagnosticOriginalEvidence::new(&source, &episode.first.capture_ref(), &originals).is_err());
}

#[tokio::test]
async fn original_source_reports_and_the_complete_cleanup_negative_use_the_existing_archive_authentication_and_recovery_owner()
 {
    use culprit_native_collector::collector::delivery::{
        object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
        recovery::RecoveryStore,
    };
    let (mut cleanup_source, cleanup_records) = diagnostic_original_evidence(Case::CleanupEmpty);
    source_at(&mut cleanup_source, 2);
    for (initial, recovered) in [
        (diagnostic_original_evidence(Case::Memory), None),
        (diagnostic_original_evidence(Case::Cleanup), Some((cleanup_source, cleanup_records))),
        replication::channel_lifecycle(),
        replication::archiver_event(),
    ] {
        let archive = tempfile::tempdir().unwrap();
        let contract = Contract::new(
            "pipeline".into(),
            "shard".into(),
            "file:source-originals".into(),
            digest(b"original-source-schema"),
        )
        .unwrap();
        let store = ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&archive.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap();
        let owner = store.acquire().await.unwrap();
        let mut harness = Harness::with_recovery_store(Some(store.id())).await;
        harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        let (source, records) = initial;
        let native = harness.capture(Frame { source, records }).await;
        assert_eq!(harness.work(1).await, 1);
        super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &native).await;
        let derived = harness
            .outbox
            .status(10, None)
            .await
            .unwrap()
            .entries
            .into_iter()
            .find(|entry| matches!(entry.request.selection, CollectionSelection::Diagnostics { .. }))
            .unwrap()
            .capture;
        super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &derived).await;
        let expected_calls = if recovered.is_some() { [2; 4] } else { [1; 4] };
        if let Some((source, records)) = recovered {
            let cleared = harness.capture(Frame { source, records }).await;
            assert_eq!(harness.work(1).await, 1);
            super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &cleared).await;
            let latest = harness.outbox.status(20, None).await.unwrap().entries.into_iter().find(|entry| {
                matches!(&entry.request.selection, CollectionSelection::Diagnostics { parent, .. } if parent.capture == cleared)
            }).unwrap().capture;
            super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &latest).await;
        }
        let heads = store.diagnostic_heads(None, 10).await.unwrap();
        assert_eq!(heads.heads.len(), 1);
        let restored = culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint(
            &store,
            &heads.heads[0],
        )
        .await
        .unwrap();
        assert_eq!(restored.checkpoint(), &harness.checkpoint().await);
        assert_eq!(harness.calls.counts(), expected_calls);
        assert!(store.pending_diagnostic_inputs(None, 10).await.unwrap().ranges.is_empty());
    }
}

#[test]
fn shared_failures_belong_to_one_run_of_an_instance_or_to_a_pool_whether_or_not_that_shows_its_start() {
    use culprit_model::MeasurementScope;
    for (case, scope) in [(Case::Memory, MeasurementScope::Server), (Case::MemoryPool, MeasurementScope::Pool)] {
        let (source, rows) = diagnostic_original_evidence(case);
        assert!(source.target.database().is_none());
        assert_eq!(
            diagnostic_original_input_qualification(Some(&source)),
            DiagnosticInputQualification::Qualified {
                source: DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(IncidentFamily::MemoryFailures))
            }
        );
        let original = observe(&source, &rows, None, "shared-original");
        assert_eq!(rows.len(), 2);
        let [episode] = &original.checkpoint.episodes[..] else { panic!("both rows are about the same moment") };
        assert_eq!(episode.scope.target, source.target);
        assert_eq!(episode.scope.measurement_scope, scope);
    }
    let (source, rows) = diagnostic_original_evidence(Case::Memory);
    for case in ["target-only", "missing-epoch", "foreign-member", "foreign-target"] {
        let mut changed = source.clone();
        match case {
            "target-only" => changed.partition = SourcePartition::Target,
            "missing-epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { unreachable!() };
                *epoch = None;
            }
            "foreign-member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition else {
                    unreachable!()
                };
                member.native.id = "foreign-native-member".into();
            }
            _ => {
                let CollectionTarget::Shared(owner) = &mut changed.target else { unreachable!() };
                owner.native.id = "foreign-native-target".into();
            }
        }
        let qualification = diagnostic_original_input_qualification(Some(&changed));
        assert!(matches!(qualification, DiagnosticInputQualification::Ineligible { .. }), "{case}");
        assert!(!qualification.explanation().is_empty());
        assert!(
            culprit_core::telemetry::diagnostic_custody::eligible_source(&changed, None)
                .is_ok_and(|eligible| !eligible)
        );
    }
    let (pool, pool_rows) = diagnostic_original_evidence(Case::MemoryPoolWithoutItsStart);
    assert_eq!(pool_rows.len(), 2);
    // Nobody knows when the process of this pool was started. Each event still says when it happened.
    assert_eq!(pool.partition.native_epoch(), None);
    assert!(matches!(
        diagnostic_original_input_qualification(Some(&pool)),
        DiagnosticInputQualification::Qualified { .. }
    ));
    assert!(culprit_core::telemetry::diagnostic_custody::eligible_source(&pool, None).is_ok_and(|eligible| eligible));
    let mut partial = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut partial.observation else { unreachable!() };
    snapshot.sources[0] = StateSourceCoverage::observed(snapshot.sources[0].source.clone(), 2, false);
    let update = observe(&partial, &rows, None, "partial-shared-buffer");
    assert_eq!(update.checkpoint.episodes.len(), 1);
    assert_eq!(update.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Happened);
}

#[tokio::test]
async fn unresolved_history_stays_canonically_retained_without_invalid_local_or_archived_incident_work() {
    use culprit_native_collector::collector::delivery::{
        object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
        recovery::RecoveryStore,
    };
    let (source, records) = diagnostic_original_evidence(Case::HistoryUnresolved);
    let archive = tempfile::tempdir().unwrap();
    let contract = Contract::new(
        "pipeline".into(),
        "shard".into(),
        "file:unresolved-history".into(),
        digest(b"history-original-schema"),
    )
    .unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let mut harness = Harness::with_recovery_store(Some(store.id())).await;
    harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    let identity = harness.capture(Frame { source: source.clone(), records: records.clone() }).await;
    assert_eq!(harness.work(1).await, 0, "no unrepresentable original is pinned as diagnostic debt");
    let committed = super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &identity).await;
    let original = culprit_evidence::delivery::recovery::reopen(&store, &committed.manifest().range_id).await.unwrap();
    assert!(original.manifest().reference_coverage.integrity_complete);
    assert!(!original.manifest().reference_coverage.complete);
    assert!(store.pending_diagnostic_inputs(None, 10).await.unwrap().ranges.is_empty());
    assert!(
        culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_input(
            &store,
            &committed.manifest().range_id
        )
        .await
        .is_err()
    );
    let exported = ExportedRecord::new(&source, &identity, records[0].clone()).unwrap();
    assert!(exported.record_id.is_none());
    let mut expected = records[0].clone();
    let TelemetryRecord::QueryRuntime(runtime) = &mut expected else { unreachable!() };
    // The original instants use the canonical export notation; every other native value stays exact.
    runtime.first_execution_at = Some("2020-01-01T06:01:00.000000000Z".into());
    runtime.last_execution_at = Some("2020-01-01T06:59:00.000000000Z".into());
    assert_eq!(exported.record, expected);
    assert!(DiagnosticEvidenceRef::from_export(&source, &digest(b"original-manifest"), &exported, 0).is_err());
    assert_eq!(harness.calls.counts(), [1, 1, 1, 1]);
}

#[test]
fn complete_original_definition_identity_accepts_unavailable_sql_but_rejects_missing_or_tampered_coverage() {
    let (source, rows) = diagnostic_original_evidence(Case::HistoryException);
    let mut references = culprit_core::telemetry::ObservationReferences::default();
    for row in &rows {
        references.record(row);
    }
    let complete = references.coverage(true, Some(&source));
    assert!(complete.complete);
    assert!(rows.iter().any(|row| matches!(row, TelemetryRecord::PlanDefinition(plan)
        if matches!(plan.plan, DefinitionPayload::Unavailable { .. }))));
    assert!(culprit_core::telemetry::diagnostic_custody::eligible_manifest(&source, None, &complete).unwrap());
    let (unresolved, rows) = diagnostic_original_evidence(Case::HistoryUnresolved);
    let mut references = culprit_core::telemetry::ObservationReferences::default();
    for row in &rows {
        references.record(row);
    }
    let mut incomplete = references.coverage(true, Some(&unresolved));
    assert!(incomplete.integrity_complete && !incomplete.complete);
    assert!(!culprit_core::telemetry::diagnostic_custody::eligible_manifest(&unresolved, None, &incomplete).unwrap());
    incomplete.complete = true;
    assert!(!culprit_core::telemetry::diagnostic_custody::eligible_manifest(&unresolved, None, &incomplete).unwrap());
}

mod busy_day;
mod failed_jobs;
mod history_reconciliation;
mod moments;
mod replication;

fn require_original_dataset(source: &CollectionDescription, rows: &[TelemetryRecord], other: SnapshotDataset) {
    let capture = original_capture("source-dataset");
    let mut switched = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut switched.observation else { panic!() };
    assert_ne!(snapshot.dataset, other);
    snapshot.dataset = other;
    assert!(switched.partition_is_consistent());
    for row in rows {
        ExportedRecord::new(source, &capture, row.clone()).unwrap();
        row.validate_retained_native_row(source).unwrap();
        assert!(ExportedRecord::new(&switched, &capture, row.clone()).is_err());
        assert!(row.validate_retained_native_row(&switched).is_err());
    }
}

#[test]
fn postgres_cleanup_owners_cannot_move_to_an_unrelated_operational_capture() {
    let (source, rows) = crate::capture_fixtures::observations::retention_evidence();
    require_original_dataset(&source, &rows, SnapshotDataset::Operational);
}

#[test]
fn a_server_retention_holder_keeps_its_native_scope_through_publication() {
    use culprit_model::MeasurementScope;
    let (source, rows) = crate::capture_fixtures::observations::retention_evidence();
    let original = &rows[1];
    let exported = ExportedRecord::new(&source, &original_capture("slot-scope"), original.clone()).unwrap();
    let row = exported.record.operational().unwrap();
    assert_eq!(row.scope, MeasurementScope::Server);
    let mut changed = original.clone();
    let TelemetryRecord::Operational(point) = &mut changed else { panic!() };
    point.scope = MeasurementScope::Database;
    assert!(ExportedRecord::new(&source, &original_capture("slot-relabelled"), changed.clone()).is_err());
    assert!(changed.validate_retained_native_row(&source).is_err());
}

#[test]
fn ysql_termination_replays_as_one_historical_observation_without_contacting_a_node() {
    let node = "0123456789abcdef0123456789abcdef";
    let ended = "2020-01-01T11:59:59Z";
    let reason = culprit_yugabyte_portable::reports::TerminationReason::TempFileLimit;
    let source = ysql_source(node, YB_TERMINATED_QUERIES_SOURCE);
    let ended_as = |emitter: &str, query: &str, reason: culprit_yugabyte_portable::reports::TerminationReason| {
        let point = YsqlTerminationObservation {
            node: node.into(),
            database_oid: 16384,
            emitter_node: Some(emitter.into()),
            query_id: Some(query.into()),
            started_at: None,
            ended_at: ended.into(),
            reason,
            history_complete: false,
        };
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            YB_TERMINATED_QUERIES_SOURCE,
            point.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Yugabyte(
                culprit_yugabyte_knowledge::evidence::YugabyteFact::Termination(Box::new(point)),
            )),
        ))
    };
    let row_for = |emitter, reason| ended_as(emitter, "537", reason);
    for reason in [
        culprit_yugabyte_portable::reports::TerminationReason::Sigkill,
        culprit_yugabyte_portable::reports::TerminationReason::Sigsegv,
    ] {
        let rows = [row_for(node, reason)];
        assert_eq!(rows[0].operational().unwrap().scope, culprit_model::MeasurementScope::Node);
        require_original_dataset(&source, &rows, SnapshotDataset::Cleanup);
        let update = observe(&source, &rows, None, "ysql-retained");
        assert_eq!(update.revisions.len(), 1);
        let episode = &update.revisions[0].episode;
        assert!(episode.original_observation_matches(&source, &rows[0]));
        assert_eq!(episode.scope.measurement_scope, culprit_model::MeasurementScope::Node);
        assert!(episode.recovery.is_none());
        assert!(update.focuses.is_empty());
        let mut later = source.clone();
        source_at(&mut later, 2);
        let repeat = observe(&later, &rows, Some(&update.checkpoint), "ysql-replay");
        assert!(repeat.revisions.is_empty() && repeat.refusals.is_empty(), "it ended once");
        assert_eq!(repeat.checkpoint.episodes[0].id, episode.id);
    }
    for record in
        [row_for("different", reason), row_for(node, culprit_yugabyte_portable::reports::TerminationReason::Other)]
    {
        assert!(observe(&source, &[record], None, "ysql-quiet").revisions.is_empty());
    }
    // The limit that somebody chose ends a query now and then. Again and again it is one incident of its node.
    let limited: Vec<_> = (0..5).map(|query| ended_as(node, &(537 + query).to_string(), reason)).collect();
    let holding = |rows: u32| {
        let mut source = source.clone();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.records = rows;
        snapshot.sources = vec![StateSourceCoverage::observed(YB_TERMINATED_QUERIES_SOURCE.into(), rows, false)];
        source
    };
    let quiet = observe(&holding(4), &limited[..4], None, "ysql-four");
    assert!(quiet.revisions.is_empty() && quiet.focuses.is_empty());
    let update = observe(&holding(5), &limited, None, "ysql-five");
    let [revision] = &update.revisions[..] else { panic!("{} revisions", update.revisions.len()) };
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Happened);
    assert_eq!(revision.episode.moments.as_ref().unwrap().times, 5);
    let mut later = holding(5);
    source_at(&mut later, 2);
    let repeat = observe(&later, &limited, Some(&update.checkpoint), "ysql-five-again");
    assert!(repeat.revisions.is_empty() && repeat.refusals.is_empty(), "the same five");
}

fn ysql_source(node: &str, input: &str) -> CollectionDescription {
    CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::YUGABYTE,
            "app",
            "route.invalid",
            5433,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: ysql_operational_source(node),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed(input.into(), 1, false)],
        }),
    }
}

#[test]
fn tserver_limit_requires_the_same_node_clock_and_numeric_root_tracker_limit() {
    use culprit_model::MeasurementScope::Node;
    let node = "0123456789abcdef0123456789abcdef";
    let source = ysql_source(node, "yb_servers_metrics");
    for (owner, used, limit, at, expected) in [
        (node, 99, 100, "2020-01-01T12:00:01Z", false),
        (node, 100, 100, "2020-01-01T12:00:01Z", true),
        (node, 110, 100, "2020-01-01T12:00:01Z", true),
        (node, 110, 0, "2020-01-01T12:00:01Z", false),
        ("0123456789abcdef0123456789abcdea", 110, 100, "2020-01-01T12:00:01Z", true),
        ("different", 110, 100, "2020-01-01T12:00:01Z", false),
        (node, 110, 100, "2020-01-01T12:00:10Z", false),
    ] {
        let sample = NativeCounterSet {
            identity: NativeIdentity::new(owner).qualified("node", owner),
            scope: Node,
            counters: vec![
                NativeCounterSample::gauge(
                    "tserver-root-tracked-bytes",
                    used,
                    CounterUnit::Bytes,
                    Node,
                    "yb_servers_metrics",
                    "tracked",
                ),
                NativeCounterSample::gauge(
                    "tserver-root-hard-limit",
                    limit,
                    CounterUnit::Bytes,
                    Node,
                    "yb_servers_metrics",
                    "hard_limit",
                ),
            ],
            properties: [
                ("shared-host", "true"),
                ("available", "true"),
                ("observed-from", "2020-01-01T12:00:00Z"),
                ("observed-until", at),
            ]
            .map(|(k, v)| (k.into(), v.into()))
            .into(),
            ratios: vec![],
            ratio_gaps: vec![],
        };
        let row = TelemetryRecord::Operational(
            culprit_core::Observation::from_counters("yb_servers_metrics", sample).unwrap(),
        );
        assert_eq!(!observe(&source, &[row], None, "tserver-point").revisions.is_empty(), expected);
    }
}
mod cleanup;

mod thread_pool;

/// The capture that a read of five minutes makes. It ends when they do.
fn ysql_read(rows: &[TelemetryRecord], until: &str, end: &str) -> CollectionDescription {
    let (mut source, _) = ysql_storage_wait_evidence();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    (snapshot.observed_from, snapshot.observed_until) = (until.into(), end.into());
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::collected(LONG_WAITS_SOURCE.into(), snapshot.records)];
    source
}

/// The disk was slow until ten seconds after noon. A read looks back five minutes, and there is one every five minutes. So
/// the incident ends five to ten minutes after the disk is fast again.
#[test]
fn slow_storage_is_one_incident_for_its_node_until_five_minutes_show_none() {
    let (source, rows) = ysql_storage_wait_evidence();
    let first = observe(&source, &rows, None, "ysql-storage");
    let [episode] = &first.checkpoint.episodes[..] else { panic!("expected an incident for the node") };
    let DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, .. } =
        &episode.signal
    else {
        panic!()
    };
    assert!(incident.original_detail(&source, &rows[0]).unwrap().contains("In 30 of the last 300 seconds"));

    let short = |request: &str| LongWait {
        request_id: request.into(),
        first: "2020-01-01T12:00:02Z".into(),
        last: "2020-01-01T12:00:10Z".into(),
        ..ysql_long_wait(WaitedFor::Storage { node: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(), slow_ms: 8_000 })
    };
    let others = ["22345678-1111-2222-3333-444444444444", "32345678-1111-2222-3333-444444444444"]
        .map(|request| ysql_long_wait_row(&short(request), "2020-01-01T12:00:00Z", "2020-01-01T12:05:00Z"));
    let next = ysql_read(&others, "2020-01-01T12:05:00Z", "2020-01-01T12:05:01Z");
    assert!(observe(&next, &others, None, "short").revisions.is_empty(), "eight seconds alone open nothing");
    let second = observe(&next, &others, Some(&first.checkpoint), "ysql-storage-again");
    let [still] = &second.checkpoint.episodes[..] else { panic!("other requests wait for the same storage") };
    assert_eq!((&still.id, still.lifecycle), (&episode.id, DiagnosticLifecycle::Active));

    let quiet = ysql_read(&[], "2020-01-01T12:10:00Z", "2020-01-01T12:10:01Z");
    let third = observe(&quiet, &[], Some(&second.checkpoint), "ysql-storage-over");
    let [over] = &third.revisions[..] else { panic!("the storage has been fast for five minutes") };
    assert_eq!((&over.episode.id, over.episode.lifecycle), (&episode.id, DiagnosticLifecycle::Resolved));
}

/// Several nodes can have a slow disk at the same time, and a wait for a row beside it is another trouble.
#[test]
fn each_slow_node_and_the_held_rows_have_an_incident_of_their_own() {
    let [one, other] = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"];
    let slow = |node: &str| WaitedFor::Storage { node: node.into(), slow_ms: 40_000 };
    let unknown = |slow_node| WaitedFor::Unknown { why: NotAsked::NotAllowed, waited_ms: 40_000, slow_node };
    let waits =
        [slow(one), slow(one), slow(other), WaitedFor::Row { waited_ms: 31_000 }, unknown(Some(other.to_owned()))];
    let row_of = |request: u32, operation, why| {
        let request_id = format!("{request:08x}-1111-2222-3333-444444444444");
        let wait = LongWait { request_id, operation: Some(operation), ..ysql_long_wait(why) };
        ysql_long_wait_row(&wait, "2020-01-01T11:55:00Z", "2020-01-01T12:00:00Z")
    };
    let rows: Vec<_> =
        (1..).zip(waits).map(|(request, why)| row_of(request, YsqlStorageOperation::Write, why)).collect();
    let opened = |rows: &[TelemetryRecord], id| {
        observe(&ysql_read(rows, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"), rows, None, id).revisions.len()
    };
    assert_eq!(opened(&rows, "ysql-three"), 3);
    // Healthy work shows each of them for as long: a large scan, a bulk load, and a function or a trigger for each row.
    for operation in [YsqlStorageOperation::Read, YsqlStorageOperation::Flush, YsqlStorageOperation::Write] {
        assert_eq!(opened(&[row_of(9, operation, unknown(None))], "ysql-unknown"), 0, "{operation:?}");
    }
}

#[test]
fn a_changed_long_wait_opens_nothing() {
    let (source, rows) = ysql_storage_wait_evidence();
    let [TelemetryRecord::Operational(row)] = rows.as_slice() else { panic!() };
    for (name, value) in [
        ("node", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ("requested-end", "2020-01-01T13:00:00Z"),
        ("waited-for", "other"),
        ("last-sample", "2020-01-01T11:58:58Z"),
        ("slow-ms", "0"),
    ] {
        let mut invalid = row.clone();
        let culprit_core::ObservationBody::CounterSet(point) = &mut invalid.body else { panic!() };
        let fields = if name == "node" { &mut point.identity.qualifiers } else { &mut point.properties };
        assert!(fields.insert(name.into(), value.into()).is_some(), "{name}");
        invalid.key = point.key().unwrap();
        let invalid = TelemetryRecord::Operational(invalid);
        assert!(DiagnosticOriginalCondition::from_record(&source, &invalid).is_none(), "{name}");
    }
}

/// What the polls remember: in a case of theirs, this process waited for a lock at that time.
fn polls_saw(server: &SourcePartition, process: u32, at: &str, known_by: KnownBy) -> PollWatch {
    let at = culprit_model::UtcInstant::parse(at).unwrap();
    let generation = "2020-01-01T11:00:00Z".to_owned();
    let request = culprit_model::ActivityKey {
        session: culprit_model::NativeActivityIdentity {
            id: format!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/{process}"),
            generation: generation.clone(),
        },
        request: Some(culprit_model::NativeActivityIdentity { id: "statement".into(), generation }),
        transaction: None,
    };
    let case = CaseLink { id: "c".repeat(64), first_seen_at: at.clone(), known_by };
    PollWatch {
        scope_id: "5".repeat(64),
        partition: server.clone(),
        hides_its_start: false,
        at: at.clone(),
        reached: WatchMark { polls: 1, covered_ms: culprit_model::Counter::new(0) },
        ended: vec![],
        short: ShortWaits::default(),
        pausing: vec![],
        long: vec![],
        texts: vec![],
        spoken_for: vec![SpokenFor { request, from: at.clone(), until: at, case }],
    }
}

/// The fixture has samples of process 4711 from 11:58:58 to 11:59:28. It writes a single row.
#[test]
fn a_sampled_wait_for_a_row_and_the_incident_of_the_polls_are_one_in_both_orders() {
    let (source, rows) = ysql_held_row_evidence();
    let opened = observe(&source, &rows, None, "row-alone");
    let [alone] = &opened.checkpoint.episodes[..] else { panic!("without the lock view it is the only sign") };
    assert_eq!(alone.goes_on_in, None);
    let polls_saw = |process, at, known_by| polls_saw(&source.partition, process, at, known_by);
    let after = |watch: PollWatch, rows: &[TelemetryRecord]| {
        let before = DiagnosticCheckpoint { watches: watch.into(), episodes: vec![], ..opened.checkpoint.clone() };
        observe(&source, rows, Some(&before), "row-after-a-poll").checkpoint.episodes.len()
    };
    let between = "2020-01-01T11:59:10Z";
    assert_eq!(after(polls_saw(4711, between, KnownBy::Name), &rows), 0, "the poll named who holds the lock");
    assert_eq!(
        after(polls_saw(4711, between, KnownBy::Count), &rows),
        0,
        "the server counted this wait without a name"
    );
    assert_eq!(after(polls_saw(4712, between, KnownBy::Name), &rows), 1, "another session waited for that lock");
    assert_eq!(after(polls_saw(4711, "2020-01-01T11:58:57Z", KnownBy::Name), &rows), 1, "that wait was over by then");

    let held = WaitedFor::Row { waited_ms: 30_000 };
    let reading = LongWait { operation: Some(YsqlStorageOperation::Read), ..ysql_long_wait(held) };
    let read = [ysql_long_wait_row(&reading, "2020-01-01T11:55:00Z", "2020-01-01T12:00:00Z")];
    assert_eq!(after(polls_saw(4711, between, KnownBy::Name), &read), 0);
    assert_eq!(
        after(polls_saw(4711, between, KnownBy::Count), &read),
        1,
        "a statement that reads has a name in the lock view"
    );

    let (_, slow) = ysql_storage_wait_evidence();
    assert_eq!(after(polls_saw(4711, between, KnownBy::Name), &slow), 1, "a lock doesn't explain a slow disk");

    // The poll came after the samples had opened an incident. That one ends with the name of the other.
    let before =
        DiagnosticCheckpoint { watches: polls_saw(4711, between, KnownBy::Name).into(), ..opened.checkpoint.clone() };
    let next = observe(&source, &rows, Some(&before), "row-again");
    let [same] = &next.checkpoint.episodes[..] else { panic!("no second incident") };
    assert_eq!((&same.id, same.goes_on_in.as_ref().map(|case| case.id.clone())), (&alone.id, Some("c".repeat(64))));
    let without = DiagnosticCheckpoint { watches: Default::default(), ..next.checkpoint.clone() };
    let later = observe(&source, &rows, Some(&without), "row-once-more");
    assert_eq!(later.checkpoint.episodes[0].goes_on_in, same.goes_on_in, "it stays");
}

#[test]
fn materialization_recovers_only_when_the_same_monitored_view_meets_its_deadline() {
    use crate::capture_fixtures::jobs::JobsCase;
    use crate::capture_fixtures::jobs::jobs_evidence;
    let sample = |second: u32, boundary: &str, mat_id: u32, minutes: u32| {
        let (mut source, mut rows) = jobs_evidence(JobsCase::AggregateConfiguration);
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope { metadata },
                )),
        } = &mut source.observation
        else {
            panic!()
        };
        snapshot.observed_from = format!("2020-01-01T12:00:{second:02}Z");
        snapshot.observed_until = format!("2020-01-01T12:00:{:02}Z", second + 1);
        metadata.run_window.from = "2019-12-31T12:00:00Z".into();
        metadata.run_window.until = snapshot.observed_from.clone();
        let [TelemetryRecord::Operational(row)] = rows.as_mut_slice() else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(point),
        )) = &mut row.body
        else {
            panic!()
        };
        point.observed_at = snapshot.observed_from.clone();
        point.materialized_only = true;
        point.materialization = Some(TimescaleMaterialization {
            boundary: boundary.into(),
            pending: None,
            objective: Some(TimescaleMaterializationObjective {
                extension: metadata.extension.as_ref().unwrap().key().unwrap(),
                materialization_id: mat_id,
                server_started_at: "2019-12-30T00:00:00Z".into(),
                max_lag_minutes: minutes,
            }),
        });
        row.key = point.key().unwrap();
        (source, rows)
    };
    let (source, rows) = sample(0, "2020-01-01T10:59:59Z", 7, 60);
    let opened = observe(&source, &rows, None, "aggregate-deadline");
    let [episode] = &opened.checkpoint.episodes[..] else { panic!("expected a single late aggregate") };
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    for (mat, minutes, expected) in [(8, 60, false), (7, 120, false), (7, 60, true)] {
        let (later, rows) = sample(10, "2020-01-01T11:00:10Z", mat, minutes);
        let update = observe(&later, &rows, Some(&opened.checkpoint), "aggregate-followup");
        let resolved = update
            .revisions
            .iter()
            .map(|revision| &revision.episode)
            .find(|current| current.id == episode.id && current.lifecycle == DiagnosticLifecycle::Resolved);
        assert_eq!(resolved.is_some(), expected);
        if let Some(resolved) = resolved {
            let proof = resolved.recovery.as_ref().unwrap();
            assert_eq!(proof.observation().unwrap().native_key, rows[0].native_identity());
            assert!(resolved.matches_recovery_header(proof, &later, proof.capture(), None));
            let mut unverified = resolved.clone();
            unverified.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: proof.capture().clone() });
            assert!(!unverified.is_valid());
        }
    }
}

mod mysql_digest;
mod sealed_history;
