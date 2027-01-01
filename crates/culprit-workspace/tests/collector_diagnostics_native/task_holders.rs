use super::*;
use crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticSignal;
use crate::capture_fixtures::mssql_test_ext::{DiagnosticEpisodeMssqlTestExt, PageTaskHolderFocus};
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_task_holders::PageTaskHolderFixture;
use crate::capture_fixtures::page_task_holders::page_task_holder_fixture;
use crate::capture_fixtures::{MssqlFact, PageWaitObservation};
use culprit_core::telemetry::EngineDiagnosis;
use culprit_core::telemetry::EngineSignal;
use culprit_core::telemetry::{EngineFocus, plan_from_later_row};
use culprit_core::{Observation, ObservationBody, facts::EngineFact};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::{ActivityScopeBasis, MeasurementScope, plan::digest};
use culprit_mssql::{
    diagnostic_report::MssqlDiagnosticReport,
    request_work::page_waits::{PageWaitResolution, holders::PageTaskHolderRelation, writers::PageWriterTargetState},
};
use culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint;
use culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_input;
use culprit_native_collector::collector::delivery::object_store::{
    NativeRecovery, ObjectRecoveryStore, files::FileObjects,
};
use culprit_native_collector::collector::delivery::recovery::RecoveryStore;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{
    ActivityPopulation, CollectionBudget, CollectionSubject, CollectionTarget, DiagnosticAnalysisStatus,
    DiagnosticEvidenceRef, DiagnosticLifecycle,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use tokio_util::sync::CancellationToken;

struct Scenario {
    harness: Harness,
    original: DiagnosticInput,
    page: DiagnosticInput,
    result: Frame,
    focus: PageTaskHolderFocus,
}

impl Scenario {
    async fn new(case: PageTaskHolderCase) -> Self {
        Self::with_harness(Harness::new().await, case).await
    }
    async fn with_harness(harness: Harness, case: PageTaskHolderCase) -> Self {
        Self::of(harness, page_task_holder_fixture(case)).await
    }
    async fn of(mut harness: Harness, fixture: PageTaskHolderFixture) -> Self {
        let PageTaskHolderFixture { activity_source, activity_rows, mut page_source, page_rows, source, records } =
            fixture;
        let original_capture = harness.capture(Frame { source: activity_source, records: activity_rows }).await;
        assert_eq!(harness.work(1).await, 1);
        let original = harness
            .outbox
            .diagnostic_input(&original_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap();
        let SourceObservation::Snapshot {
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageWaitTargetsScope {
                    original_activity,
                    ..
                })),
            ..
        } = &mut page_source.observation
        else {
            panic!()
        };
        *original_activity = Some(original.parent.clone());
        let page_capture = harness.capture(Frame { source: page_source, records: page_rows }).await;
        let page =
            harness.outbox.diagnostic_input(&page_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
        let DiagnosticFocusPlan::Ready(question) = plan_from_later_row(
            &page.source,
            &page.rows[0].row.record,
            &page.rows[0].reference,
            &original.activity_frame().unwrap(),
        )
        .unwrap() else {
            panic!("actual paired original receipts")
        };
        let DiagnosticFocus::Engine(EngineFocus::Mssql(
            crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus::PageTaskHolders { focus },
        )) = *question
        else {
            panic!()
        };
        let mut result = Frame { source, records };
        let SourceObservation::Snapshot {
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageTaskHoldersScope {
                    focus: declared,
                    ..
                })),
            ..
        } = &mut result.source.observation
        else {
            panic!()
        };
        *declared = focus.clone();
        let TelemetryRecord::Operational(row) = &mut result.records[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::PageTaskHolders(point),
        )) = &mut row.body
        else {
            panic!()
        };
        point.focus_key = focus.key().unwrap();
        row.key = point.key().unwrap();
        assert!(focus.accepts_observation(&result.source.snapshot_read_context().unwrap(), point));
        Self { harness, original, page, result, focus: *focus }
    }
    async fn admit(&mut self) -> DiagnosticEpisode {
        assert_eq!(self.harness.work(1).await, 1);
        self.harness
            .checkpoint()
            .await
            .episodes
            .into_iter()
            .find(|episode| {
                matches!(
                    episode.signal,
                    DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }))
                )
            })
            .unwrap()
    }
}

#[tokio::test]
async fn paired_intake_uses_the_actual_task_and_both_durable_originals_without_a_coordinator_wait() {
    let mut scenario = Scenario::new(PageTaskHolderCase::QualifiedBoth).await;
    let native_before = scenario.harness.calls.counts();
    let episode = scenario.admit().await;
    assert_eq!(scenario.harness.calls.counts(), native_before);
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.matches_page_task_holder_focus(&scenario.focus));
    assert_eq!(episode.first, scenario.page.rows[0].reference);
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
        parent, page, task, ..
    })) = &episode.signal
    else {
        panic!()
    };
    assert_eq!(parent.as_ref(), &scenario.focus.participant.parent);
    assert_eq!(page.as_ref(), &scenario.page.rows[0].reference);
    assert_eq!(task.as_ref(), &scenario.focus.task);
    assert_eq!(scenario.focus.participant.original.wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
    let revisions = scenario.harness.revisions(&scenario.page.parent.capture).await;
    let revision = revisions.iter().find(|revision| revision.episode.id == episode.id).unwrap();
    assert!(revision.inputs.contains(&scenario.focus.participant.parent));
    assert!(revision.inputs.contains(&scenario.page.rows[0].reference));
    assert_eq!(scenario.harness.work(1).await, 0, "a consumed paired population never re-admits incidents");
}

/// What the one row of this read says in the words of its engine.
fn fact(records: &mut [TelemetryRecord]) -> &mut MssqlFact {
    let [TelemetryRecord::Operational(row)] = records else { panic!("one row") };
    let ObservationBody::Engine(EngineFact::Mssql(fact)) = &mut row.body else { panic!("a row of SQL Server") };
    fact
}

/// The same three reads of a whole server that is too old to say what a page belongs to.
fn on_a_whole_server(mut fixture: PageTaskHolderFixture) -> PageTaskHolderFixture {
    let server = CollectionTarget::Shared(fixture.activity_source.partition.member().unwrap().clone());
    let unknown = |page: &mut PageWaitObservation| {
        page.request.scope = ActivityScopeBasis::InstanceMember;
        (page.resolution, page.target) = (PageWaitResolution::Unsupported, None);
        (page.statement_identity, page.plan_identity, page.index_operations) = (None, None, None);
        (page.before_check, page.after_check) = (None, None);
        assert!(page.is_valid());
    };
    let SourceObservation::Activity { snapshot, .. } = &mut fixture.activity_source.observation else { panic!() };
    (snapshot.scope, snapshot.database_writable) = (MeasurementScope::Server, None);
    snapshot.population = ActivityPopulation::UserSessionsCurrentRequestsAndBlockers;
    for record in &mut fixture.activity_rows {
        let TelemetryRecord::Activity(request) = record else { panic!("a request") };
        request.scope = ActivityScopeBasis::InstanceMember;
    }
    let MssqlFact::PageWait(page) = fact(&mut fixture.page_rows) else { panic!("a task that waits") };
    unknown(page);
    let MssqlFact::PageTaskHolders(answer) = fact(&mut fixture.records) else { panic!("who holds the page") };
    unknown(answer.page.as_mut().unwrap());
    (answer.target_state, answer.final_target) = (PageWriterTargetState::NotCompared, None);
    for point in [&mut answer.before, &mut answer.after] {
        point.database_writable = None;
        point.holder.request.as_mut().unwrap().scope = ActivityScopeBasis::InstanceMember;
    }
    for records in [&mut fixture.page_rows, &mut fixture.records] {
        let [TelemetryRecord::Operational(row)] = records.as_mut_slice() else { panic!("one row") };
        // The row also says beside its body whether it is about a database or a server.
        *row = Observation::sample(row.source.clone(), row.key.clone(), row.body.clone());
        assert_eq!(row.scope, MeasurementScope::Server);
    }
    for source in [&mut fixture.page_source, &mut fixture.source] {
        let SourceObservation::Snapshot { scope: Some(EngineFact::Mssql(scope)), .. } = &mut source.observation else {
            panic!("a read of SQL Server")
        };
        let (MssqlFact::PageWaitTargetsScope { database_writable, .. }
        | MssqlFact::PageTaskHoldersScope { database_writable, .. }) = scope
        else {
            panic!("the tasks of a poll, or the holders of a page")
        };
        *database_writable = None;
    }
    for source in [&mut fixture.activity_source, &mut fixture.page_source, &mut fixture.source] {
        source.target = server.clone();
    }
    fixture
}

#[tokio::test]
async fn an_incident_of_a_whole_server_says_who_holds_the_page_of_its_task() {
    let fixture = on_a_whole_server(page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth));
    let CollectionTarget::Shared(server) = &fixture.activity_source.target else { panic!("a server") };
    let subject = CollectionSubject::Shared { resource: server.clone() };
    let mut harness = Harness::new().await;
    harness.policies = DiagnosticPolicies::for_activity("fixture", subject, ActivityPolicy::default()).unwrap();
    let mut scenario = Scenario::of(harness, fixture).await;
    assert!(scenario.focus.target.is_none(), "nobody knows what the page belongs to");

    let opened = scenario.admit().await;
    assert_eq!(opened.first, scenario.page.rows[0].reference);
    assert_eq!(opened.scope.measurement_scope, MeasurementScope::Server);
    assert_eq!(opened.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(opened.matches_page_task_holder_focus(&scenario.focus), "it asks who holds this page");

    let answer = scenario.harness.capture(scenario.result.clone()).await;
    assert_eq!(scenario.harness.work(1).await, 1);
    let diagnosis = scenario.harness.derived_capture(&answer).await;
    let manifest = scenario.harness.path.join("captures").join(&diagnosis.observation_id).join("manifest.json");
    let manifest: CollectionManifest = serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
    let SourceObservation::Diagnostics(diagnosis) = manifest.description.unwrap().observation else {
        panic!("a diagnosis")
    };
    let refused: Vec<_> = diagnosis.refusals.iter().collect();
    assert!(refused.is_empty(), "the answer of the server doesn't reach its incident: {refused:?}");
    let history = scenario.harness.revisions(&answer).await;
    let answered = &history.iter().find(|revision| revision.episode.id == opened.id).unwrap().episode;
    assert_eq!(answered.analysis, DiagnosticAnalysisStatus::Analyzed);
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageTaskHolders {
        observation,
        ..
    }))) = &answered.report
    else {
        panic!("{:?}", answered.report)
    };
    let (_, row) = scenario.harness.outbox.diagnostic_evidence(observation).await.unwrap();
    let mut rows = [row.record];
    let MssqlFact::PageTaskHolders(answer) = fact(&mut rows) else { panic!("who holds the page") };
    let holders = [&answer.before, &answer.after].map(|point| &point.holder);
    assert!(holders.iter().all(|holder| holder.relation == PageTaskHolderRelation::QualifiedRequest));
    assert_eq!(holders.map(|holder| holder.request.as_ref().unwrap().key.session.id.as_str()), ["73", "73"]);
}

#[tokio::test]
async fn unpaired_task_population_stays_raw_evidence_and_is_not_a_pending_native_or_analysis_question() {
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let mut harness = Harness::new().await;
    let original = harness.capture(Frame { source: fixture.activity_source, records: fixture.activity_rows }).await;
    assert_eq!(harness.work(1).await, 1);
    let source = fixture.page_source.clone();
    let capture = harness.capture(Frame { source: fixture.page_source, records: fixture.page_rows }).await;
    assert!(harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
    assert_eq!(harness.work(1).await, 0);
    let directory = harness.root.path().join(format!("inspect-unpaired-{}", capture.observation_id));
    let rows = replay(&harness.path, &capture, &directory).await;
    let bytes =
        std::fs::read(harness.path.join("captures").join(&capture.observation_id).join("manifest.json")).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(&bytes), &rows[0], 0).unwrap();
    assert_eq!(harness.outbox.diagnostic_evidence(&reference).await.unwrap().1, rows[0]);
    assert!(!harness.checkpoint().await.episodes.iter().any(|episode| matches!(
        episode.signal,
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }))
    )));
    assert_ne!(capture, original);
}

#[tokio::test]
async fn declaration_only_holder_recipe_defers_the_exact_question_without_native_work() {
    let mut scenario = Scenario::new(PageTaskHolderCase::QualifiedBoth).await;
    let recipe = RecipeDescriptor {
        id: "fixture.task-holders".into(),
        version: 1,
        late_by_seconds: 0,
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders,
        )),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    };
    scenario.harness.policies =
        DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default())
            .unwrap()
            .with_recipes("fixture", vec![recipe])
            .unwrap();
    let before = scenario.harness.calls.counts();
    let episode = scenario.admit().await;
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Deferred);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::CostUnqualified));
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(scenario.harness.calls.counts(), before);
    assert!(episode.matches_page_task_holder_focus(&scenario.focus));
}

#[tokio::test]
async fn settled_holder_results_retire_only_their_question_and_leave_immutable_original_history() {
    for case in [
        PageTaskHolderCase::QualifiedBoth,
        PageTaskHolderCase::ChangedRequest,
        PageTaskHolderCase::PermissionUnavailable,
    ] {
        let mut scenario = Scenario::new(case).await;
        let original_episode = scenario.admit().await;
        let input = scenario.harness.capture(scenario.result.clone()).await;
        assert_eq!(scenario.harness.work(1).await, 1);
        let open = scenario.harness.checkpoint().await.episodes;
        let open = open.iter().find(|episode| episode.id == original_episode.id).expect("its request goes on");
        assert!(!open.analysis.needs_work());
        let history = scenario.harness.revisions(&input).await;
        let episode = &history.iter().find(|revision| revision.episode.id == original_episode.id).unwrap().episode;
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
        assert_eq!(episode.first, original_episode.first);
        assert_eq!(episode.first_seen_at, original_episode.first_seen_at);
        assert_eq!(episode.last_seen_at, original_episode.last_seen_at);
        assert!(episode.recovery.is_none());
        assert_eq!(
            episode.analysis,
            if case == PageTaskHolderCase::QualifiedBoth {
                DiagnosticAnalysisStatus::Analyzed
            } else {
                DiagnosticAnalysisStatus::Unresolved
            }
        );
        assert!(
            matches!(&episode.report,Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageTaskHolders{page,parent,..})))
            if page.as_ref()==&scenario.focus.page && parent.as_ref()==&scenario.focus.participant.parent)
        );
        for prerequisite in [&scenario.focus.page, &scenario.focus.participant.parent] {
            assert!(
                history
                    .iter()
                    .find(|revision| revision.episode.id == original_episode.id)
                    .unwrap()
                    .inputs
                    .contains(prerequisite)
            );
        }
    }
}

#[tokio::test]
async fn cancellation_keeps_the_paired_input_pending_and_does_not_open_or_acknowledge_any_source() {
    let mut scenario = Scenario::new(PageTaskHolderCase::QualifiedBoth).await;
    let stop = CancellationToken::new();
    stop.cancel();
    let before = scenario.harness.calls.counts();
    assert_eq!(
        analyze_pending(&mut scenario.harness.outbox, &scenario.harness.policies, &stop, 1, None).await.unwrap(),
        0
    );
    assert_eq!(
        scenario.harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap().parent,
        scenario.page.parent
    );
    assert_eq!(scenario.harness.calls.counts(), before);
    assert!(scenario.admit().await.matches_page_task_holder_focus(&scenario.focus));
}

#[tokio::test]
async fn cold_pending_population_recovers_its_manifest_named_original_without_a_native_baseline() {
    let archive = tempfile::tempdir().unwrap();
    let contract = Contract::new(
        "pipeline".into(),
        "shard".into(),
        "file:warehouse".into(),
        digest(b"paired-task-recovery-schema"),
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
    let mut hot = Harness::with_recovery_store(Some(store.id())).await;
    hot.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    let scenario = Scenario::with_harness(hot, PageTaskHolderCase::QualifiedBoth).await;
    let parent = scenario.original.parent.clone();
    let page = scenario.page.parent.clone();
    super::recovery::archive_capture(&scenario.harness.outbox, &store, &owner, &contract, &parent.capture).await;
    let derived = scenario.harness.outbox.status(50,None).await.unwrap().entries.into_iter()
        .find(|entry|matches!(&entry.request.selection,CollectionSelection::Diagnostics{parent:input,..} if input==&parent)).unwrap().capture;
    super::recovery::archive_capture(&scenario.harness.outbox, &store, &owner, &contract, &derived).await;
    let native =
        super::recovery::archive_capture(&scenario.harness.outbox, &store, &owner, &contract, &page.capture).await;
    let pending = store.pending_diagnostic_inputs(None, 10).await.unwrap();
    assert!(pending.ranges.iter().any(|range| range.capture == page.capture));
    let heads = store.diagnostic_heads(None, 10).await.unwrap();
    let recovered = load_diagnostic_checkpoint(&store, &heads.heads[0]).await.unwrap();
    let native_before = scenario.harness.calls.counts();
    let calls = scenario.harness.calls.clone();
    drop(scenario);
    let mut cold = Harness::with_recovery_store(Some(store.id())).await;
    cold.calls = calls;
    cold.outbox.restore_diagnostics(recovered).await.unwrap();
    cold.outbox
        .restore_diagnostic_input(
            "fixture",
            load_diagnostic_input(&store, &native.manifest().range_id).await.unwrap(),
            &store,
        )
        .await
        .unwrap();
    cold.outbox.begin_diagnostic_epoch(&owner, pending.high_sequence).await.unwrap();
    assert_eq!(
        analyze_pending(&mut cold.outbox, &cold.policies, &CancellationToken::new(), 1, Some(&store)).await.unwrap(),
        1
    );
    assert_eq!(
        cold.calls.counts(),
        native_before,
        "cold intake reads authenticated artifacts, never a new native baseline"
    );
    let checkpoint = cold.checkpoint().await;
    let episode = checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }))
            )
        })
        .unwrap();
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
        parent: original,
        page: observed,
        ..
    })) = &episode.signal
    else {
        panic!()
    };
    assert_eq!(original.capture_ref(), parent);
    assert_eq!(observed.capture_ref(), page);
    let restored =
        cold.outbox.diagnostic_input(&parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert_eq!(restored.parent, parent);
    assert_eq!(
        cold.outbox.diagnostic_input_state(&parent, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        culprit_native_collector::collector::outbox::DiagnosticInputState::EvidenceOnly
    );
}
