use super::super::RouteBindings;
use super::{
    runtime::Runtime,
    source_reads::recovery::{archive_ready, cold_start},
    support::{Frame, Harness, seal},
};
use crate::capture_fixtures::clickhouse::{clickhouse_repeated_failures, observed};
use crate::collector::{
    delivery::object_store::{NativeRecovery, ObjectRecoveryStore, memory_fixture::MemoryBlobs},
    diagnostics::{DiagnosticPolicies, drain_pending},
    fleet::scheduler::Outcome,
    outbox::Outbox,
};
use culprit_clickhouse_knowledge::evidence::{ClickHouseExecution, ClickHouseInvestigation, ClickHouseObservation};
use culprit_core::telemetry::SnapshotInput;
use culprit_core::telemetry::*;
use culprit_evidence::delivery::{contract::Contract, mutations::Fence};
use culprit_model::{CaptureIdentity, coverage::StateSourceCoverage, error_detail::CollectionStop, plan::digest};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionTarget, DiagnosisRefusal, DiagnosticAnalysisStatus,
    DiagnosticEvidenceRef, collector_fleet::DiagnosticAnalysisIssue,
};
use tokio_util::sync::CancellationToken;

pub(super) async fn original_incident() -> (Runtime, DiagnosticEvidenceRef, DiagnosticPolicies) {
    incident_beside(None).await
}

async fn incident_beside(archive: Option<&Fence>) -> (Runtime, DiagnosticEvidenceRef, DiagnosticPolicies) {
    let (source, records) = clickhouse_repeated_failures(&[941_122]);
    failed_execution(1, archive, Frame { source, records }).await
}

/// The incidents of this sample, beside so many page waits. Their questions go to the query log.
pub(super) async fn failed_execution(
    page_waits: usize,
    archive: Option<&Fence>,
    original: Frame,
) -> (Runtime, DiagnosticEvidenceRef, DiagnosticPolicies) {
    let source = original.source.clone();
    let mut harness = Harness::with_recovery_store(page_waits, archive).await.that_reads_snapshots().await;
    let mut recipe = RecipeDescriptor {
        id: "fixture.recorded-execution".into(),
        version: 1,
        late_by_seconds: 0,
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    };
    let policy = BuiltinRecipeSafety {
        id: "fixture.recorded-policy".into(),
        version: 1,
        recipe_id: recipe.id.clone(),
        recipe_version: 1,
        purpose: recipe.purpose,
        selector: recipe.selector.clone(),
        component: harness.backend.component.clone(),
        templates_sha256: digest(b"exact-reader"),
        budget: recipe.budget.clone(),
    };
    recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(policy));
    harness.backend.recipe = recipe.clone();
    harness.backend.activity = original.clone();
    let parent = seal(&mut harness.outbox, original).await;
    let policies = DiagnosticPolicies::from_inventory(&harness.inventory, "one")
        .unwrap()
        .with_recipes("saved-source", vec![recipe])
        .unwrap();
    drain_pending(&mut harness.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    // Like the fleet: no question goes to where this source was read if nobody can prove which server that was.
    if RouteBindings::accepts_source(&source) {
        harness.bindings.observe("target", &source, &harness.backend.revision).unwrap();
    }
    (Runtime::from_captured_fixture(harness).await, parent, policies)
}

/// The incident with its answer, and the diagnosis that has it. The next read of the log decides whether it goes on, so it
/// stays open and owes nothing.
pub(super) async fn answered_episode(
    outbox: &Outbox,
    original: &DiagnosticEpisode,
) -> (CaptureIdentity, DiagnosticEpisode) {
    let working = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    let is_same = |episode: &&DiagnosticEpisode| episode.id == original.id;
    let mut found = working.checkpoints.iter().filter_map(|checkpoint| {
        checkpoint.episodes.iter().find(is_same).map(|episode| (&checkpoint.input, episode.clone()))
    });
    let (Some((input, episode)), None) = (found.next(), found.next()) else { panic!("one open incident") };
    assert!(!episode.has_owed_question() && episode.goes_on());
    let entries = outbox.status(100, None).await.unwrap().entries;
    let is_diagnosis = |selection: &CollectionSelection| matches!(selection, CollectionSelection::Diagnostics { parent, .. } if parent.capture == input.capture);
    let diagnosis = entries.into_iter().find(|entry| is_diagnosis(&entry.request.selection)).unwrap();
    (diagnosis.capture, episode)
}

#[tokio::test]
async fn terminal_failure_schedules_one_authenticated_archive_capture() {
    let (mut runtime, parent, policies) = original_incident().await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
    assert_eq!(intent.focus.parent(), &parent);
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Operational,
        input: Some(SnapshotInput::Target(target)),
    } = intent.selection().unwrap()
    else {
        panic!()
    };
    let culprit_core::facts::EngineFact::Clickhouse(
        culprit_clickhouse_knowledge::evidence::ClickhouseFact::ClickHouseInvestigationScope { focus },
    ) = *target
    else {
        panic!()
    };
    assert_eq!(focus.table.as_deref(), Some("orders"));
    assert_eq!(focus.request.query_id, "941122-1");
    let outcome = runtime.execute(&job).await.outcome;
    let Outcome::FocusedComplete { result } = &outcome else { panic!("recorded lookup did not complete") };
    let manifest = runtime.fixture.outbox.verify(&result.capture.observation_id).await.unwrap();
    assert_eq!(manifest.investigation_intent().unwrap().unwrap(), &intent);
    let source = manifest.description.as_ref().unwrap();
    let lineage = manifest.investigation.as_ref();
    assert!(crate::collector::outbox::diagnostic_source_eligible(source, lineage).unwrap());
    assert!(!crate::collector::outbox::diagnostic_source_eligible(source, None).unwrap());
    let mut foreign = source.clone();
    let CollectionTarget::Database(database) = &mut foreign.target else { panic!("expected a database lookup") };
    database.database.push_str("-other");
    assert!(crate::collector::outbox::diagnostic_source_eligible(&foreign, lineage).is_err());
    runtime.finish(outcome).await;
    runtime.reconcile().await;
    assert!(!runtime.enroll().await);
    drain_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    let entries = runtime.fixture.outbox.status(100, None).await.unwrap().entries;
    let mut captured = false;
    for entry in entries {
        if !matches!(entry.request.selection,CollectionSelection::Diagnostics { parent: ref origin,.. } if origin.capture == parent.capture)
        {
            continue;
        }
        let root = runtime.fixture._directory.path();
        for row in
            super::runtime::replay(&root.join("outbox"), &entry.capture, &root.join(&entry.capture.observation_id))
                .await
        {
            if let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                ..
            }) = row.record
            {
                captured |= revision.episode.analysis == DiagnosticAnalysisStatus::Analyzed
                    && revision
                        .investigation
                        .as_ref()
                        .is_some_and(|event| matches!(event.outcome, DiagnosticInvestigationOutcome::Captured { .. }));
            }
        }
    }
    assert!(captured, "archive replay retains the capture linked to the original failed execution");
}

/// A report every minute shows the same trouble again before anybody had time to ask about it.
#[tokio::test]
async fn a_failure_that_came_back_before_its_question_is_still_asked_about_the_run_that_opened_the_incident() {
    let (mut runtime, parent, policies) = original_incident().await;
    let (mut source, records) = clickhouse_repeated_failures(&[941_122]);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.observed_from = "2025-01-01T12:02:00Z".into();
    snapshot.observed_until = "2025-01-01T12:02:01Z".into();
    // Like the fleet: each report shows that the way to its server still works.
    runtime.investigations.bindings.observe("target", &source, &runtime.fixture.backend.revision).unwrap();
    let again = seal(&mut runtime.fixture.outbox, Frame { source, records }).await;
    drain_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    let mut open = page.checkpoints.iter().flat_map(|checkpoint| &checkpoint.episodes);
    let episode = open.find(|episode| episode.first == parent).unwrap();
    assert_eq!(episode.latest.capture, again.capture);

    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
    assert_eq!(intent.focus.parent(), &parent);
}

/// A machine that lost its queue has the answer only in the archive, and still owes its diagnosis. That reads the failed
/// execution again, which nothing else has brought back.
#[tokio::test]
async fn a_restored_answer_is_diagnosed_and_ends_no_process_when_its_execution_is_gone() {
    for gone in [false, true] {
        let blobs = std::sync::Arc::new(MemoryBlobs::default());
        let contract =
            Contract::new("pipeline".into(), "one".into(), "file:archive".into(), digest(b"schema")).unwrap();
        let store =
            ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        let (mut runtime, parent, policies) = incident_beside(Some(&owner)).await;
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let Outcome::FocusedComplete { result } = runtime.execute(&job).await.outcome else { panic!("no answer") };
        let archived = archive_ready(&mut runtime, &store, &owner, &contract).await;
        let range = |capture: &culprit_model::CaptureIdentity| &archived[&capture.observation_id].manifest().range_id;
        let directory = tempfile::tempdir().unwrap();
        let mut cold = cold_start(directory.path(), &store, &owner, range(&result.capture)).await;
        if gone {
            blobs.lose(&format!("ranges/{}.json", range(&parent.capture)));
        }
        drain_pending(&mut cold, &policies, &CancellationToken::new(), Some(&store)).await.unwrap();
        let refused = [(("saved-source".to_owned(), DiagnosisRefusal::HistoryMissing), 1)];
        assert_eq!(cold.delivery().newest_refusals(), refused.into_iter().filter(|_| gone).collect());
        let input = cold.diagnostic_input(&result.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
        let state = cold.diagnostic_input_state(&input.parent, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
        assert_ne!(state, crate::collector::outbox::DiagnosticInputState::Pending);
    }
}

#[tokio::test]
async fn an_accepted_lookup_waits_for_its_turn_without_naming_missing_evidence() {
    let (runtime, parent, _) = original_incident().await;
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 1).await.unwrap();
    let episode = page.checkpoints[0].episodes.iter().find(|episode| episode.first == parent).unwrap();
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Deferred);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::Queued));
}

#[tokio::test]
async fn expired_execution_preserves_the_incident_without_repeating_the_lookup() {
    let (mut runtime, parent, _) = original_incident().await;
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 1).await.unwrap();
    let original = page.checkpoints[0].episodes.iter().find(|episode| episode.first == parent).unwrap();
    runtime.fixture.backend.focus_failure = Some(CollectionStop::RetentionGap);
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    let (_, episode) = answered_episode(&runtime.fixture.outbox, original).await;
    assert_eq!(episode.first, parent);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(!runtime.enroll().await);
}

/// An update of the collector can bring other statements for the same read, or other limits for them.
#[tokio::test]
async fn a_question_from_before_an_update_ends_with_its_reason_and_the_new_reader_asks_once() {
    use crate::collector::fleet::journal::FocusedSettlement;
    let (mut runtime, _, _) = original_incident().await;
    let query_log = |runtime: &Runtime| runtime.native_calls()[2];
    let polled = query_log(&runtime);
    assert!(runtime.enroll().await);
    let before = runtime.take_focus().await;
    let intent = runtime.fixture.journal.focused_intent(&before.key).await.unwrap().unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = &mut runtime.fixture.backend.recipe.admission else { panic!() };
    policy.templates_sha256 = digest(b"the reader of the next version");

    let result = runtime.execute(&before).await;
    runtime.finish(result.outcome).await;
    assert_eq!(query_log(&runtime), polled, "the new reader isn't sent with an old approval");
    let of_the_incident = async |runtime: &Runtime| {
        let issues = runtime.issues().await;
        issues.into_iter().find_map(|(id, issue)| (id == intent.episode_id).then_some(issue)).flatten()
    };
    assert_eq!(of_the_incident(&runtime).await, Some(DiagnosticAnalysisIssue::PolicyChanged));
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intent(&before.key).await.unwrap().is_none(), "it left the queue");
    let ended = runtime.fixture.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
    assert_eq!(ended.settlement, FocusedSettlement::Cancelled { reason: DiagnosticAnalysisIssue::PolicyChanged });

    assert!(runtime.enroll().await, "the incident still needs its answer");
    let after = runtime.take_focus().await;
    assert_ne!(after.key, before.key);
    let result = runtime.execute(&after).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    for _ in 0..3 {
        assert!(!runtime.enroll().await, "it was asked once");
    }
    assert_eq!(query_log(&runtime), polled + 1);
}

pub(super) fn answer(original: &Frame, focus: &ClickHouseInvestigation) -> Frame {
    let failures = original.records.iter().filter_map(|record| match observed(record) {
        Some(ClickHouseObservation::Failure(failure)) => Some(failure),
        _ => None,
    });
    let failure = failures.into_iter().find(|failure| failure.request() == focus.request).unwrap();
    let point = ClickHouseObservation::Execution(ClickHouseExecution {
        tables: failure.tables.clone(),
        endpoint: None,
        focus: failure.request(),
        family: failure.family.clone(),
        client: None,
        statement: None,
        outcome: failure.outcome.clone(),
        exception_code: failure.exception_code,
        query_duration_ms: failure.query_duration_ms,
        read_rows: failure.read_rows,
        read_bytes: failure.read_bytes,
        written_rows: failure.written_rows,
        written_bytes: failure.written_bytes,
        memory_usage: failure.memory_usage,
        profile: failure.profile.clone(),
    });
    let mut source = original.source.clone();
    source.observation = SourceObservation::engine_snapshot(
        StateSnapshotDescription {
            observed_from: "2025-01-01T12:02:00Z".into(),
            observed_until: "2025-01-01T12:02:01Z".into(),
            dataset: SnapshotDataset::Operational,
            records: 1,
            sources: vec![StateSourceCoverage::collected(point.source_name().into(), 1)],
        },
        culprit_core::facts::EngineFact::Clickhouse(
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::ClickHouseInvestigationScope {
                focus: Box::new(focus.clone()),
            },
        ),
    );
    Frame {
        source,
        records: vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            point.source_name(),
            point.identity().key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point)),
            )),
        ))],
    }
}
