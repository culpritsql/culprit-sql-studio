use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticSignal;
use culprit_checks::case::CasePart;
use culprit_core::evidence::NativeProjection;
use culprit_core::telemetry::EngineSignal;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::Counter;
use culprit_model::plan::digest;
use culprit_model::{
    coverage::SourceState,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedContextIssue, DerivedDisplayContext, DerivedParticipantRole as Role,
    },
    error::Result,
    error_detail::DeliveryProblem,
    identity::{NativeIdentity, SessionLifecycle},
    plan::ActivityClient,
    t,
    time::SourceContinuity,
};
use culprit_mssql::{
    request_work::{memory::ExecutionGrantState, task_space::TaskRequestContext},
    source_read::temporary::TemporaryResourceAnswer,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::request_work::MysqlStageObservation;
use culprit_protocol::{
    DiagnosticAnalysisStatus, SourcePartition, TelemetryStream,
    blocking::PollWatch,
    derived_diagnosis::participants::{DerivedActor, DerivedParticipant},
};
mod cleanup;
mod commit_log;
mod readable_secondary_recovery;
mod retained_failures;
mod transaction_metadata;
use super::*;
use crate::checks_synthesis::case_reading::{Claimed, Ran, TakingPart, judged, only_the_retainer};
use crate::collected_evidence::RetainedEvidenceFixture as Fixture;
use culprit_core::evidence::EvidenceCapture;
use culprit_protocol::declared_reads::ReadRow;

use crate::capture_fixtures::grant_output::GrantOutputCase;
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_writers::PageWriterCase;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;

/// The response alone proves whether its task population was capped. A saved
/// contradiction must fail evidence admission before rendering any participant.
fn assert_reopened_task_limit(episode: &DiagnosticEpisode, result: &EvidenceCapture, question: MssqlQuestion) {
    let original = result.verified_original().unwrap();
    let replay = |saved: &DiagnosticEpisode| {
        IncidentExplanations::new(&[&original]).for_episode_in(saved, crate::fixture_admission::fixture_roster())
    };
    replay(episode).unwrap();
    let mut changed = episode.clone();
    let mut stages = changed.source_reads.iter().cloned().collect::<Vec<_>>();
    let stage = stages.iter_mut().find(|row| row.focus.question == SourceReadQuestion::Mssql(question)).unwrap();
    let SourceReadStageState::Answered { answer } = &mut stage.state else { panic!() };
    let limited = match answer.as_mut() {
        SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(answer)) => &mut answer.evidence.tasks_limited,
        SourceReadAnswer::Mssql(MssqlAnswer::WorkerStarvation(answer)) => &mut answer.evidence.tasks_limited,
        _ => panic!(),
    };
    *limited = !*limited;
    changed.source_reads = culprit_core::telemetry::SourceReadStages::from_stages(stages).unwrap();
    let Err(error) = replay(&changed) else { panic!("saved limit contradicted the authenticated response") };
    assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
}

/// A complete authenticated response survives expiration of its original
/// trigger. Its saved answer cannot omit rows even if its own shape is valid.
fn assert_reopened_response(
    mut saved: DiagnosticEpisode,
    result: &EvidenceCapture,
    alter: impl FnOnce(&mut SourceReadAnswer),
) -> culprit_checks::case::JudgedExplanation {
    let original = result.verified_original().unwrap();
    let replay = |episode: &DiagnosticEpisode| {
        IncidentExplanations::new(&[&original]).for_episode_in(episode, crate::fixture_admission::fixture_roster())
    };
    let authentic = replay(&saved).unwrap();
    let mut stages = saved.source_reads.iter().cloned().collect::<Vec<_>>();
    let [stage] = stages.as_mut_slice() else { panic!() };
    let SourceReadStageState::Answered { answer } = &mut stage.state else { panic!() };
    alter(answer);
    saved.source_reads = culprit_core::telemetry::SourceReadStages::from_stages(stages).unwrap();
    let Err(error) = replay(&saved) else { panic!("saved answer omitted an authenticated response row") };
    assert_eq!(error.detail, culprit_model::error_detail::DeliveryProblem::Integrity.error().detail);
    authentic
}

fn native_caller(request: &mut ActivityObservation) {
    request.client = Some(ActivityClient {
        application: Some("db-reported-application".into()),
        user: Some("db-reported-login".into()),
        host: Some("db-reported-host".into()),
    });
    request.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: Some("db-reported-library".into()),
        client_process_id: None,
        native: None,
    }));
}
fn assert_native_caller(participant: &DerivedParticipant) {
    assert_eq!(participant.client.as_ref().unwrap().application.as_deref(), Some("db-reported-application"));
    assert_eq!(participant.client_library.as_deref(), Some("db-reported-library"));
    assert!(matches!(participant.actor, Some(DerivedActor::Activity(_))));
}

fn operational_original(capture: &EvidenceCapture) -> Result<culprit_core::telemetry::CapturedOperationalRead> {
    Ok(CapturedRows::<culprit_core::Observation>::reconstruct(&capture.verified_original()?)?.into_read())
}

async fn retained(source: CollectionDescription, records: Vec<TelemetryRecord>, sequence: u64) -> EvidenceCapture {
    let family = if source.observation.collection() == TelemetryCollection::Activity {
        EvidenceFamily::ActivityObservations
    } else {
        EvidenceFamily::OperationalSamples
    };
    Fixture::with_sequence(source, records, sequence)
        .await
        .read_families_with_recovery(&[family], RecoveryPayloadBudget::default())
        .await
}
/// What the shared rule for blocking answers to the wait in `basis`, from the originals that the question brought back.
fn blocking_answer(
    basis: &EvidenceCapture,
    captured: &EvidenceCapture,
    episode: DiagnosticEpisode,
    at: &str,
) -> DiagnosticRevision {
    answered_lock_wait(&basis.verified_original().unwrap(), &captured.verified_original().unwrap(), episode, at)
}
/// What the polls left after they had seen nobody wait for 16 minutes. An incident goes on until 15 of them have passed,
/// because the next request can wait for the same in a moment. No test sits through them.
fn after_quiet_minutes(episode: &DiagnosticEpisode) -> PollWatch {
    let scope = (&episode.scope.partition, episode.latest.source_scope_id.as_str());
    let mut watch = culprit_checks::blocking::watched(None, scope, &episode.last_seen_at, true);
    watch.reached.polls += 16;
    watch.reached.covered_ms = Counter::new(16 * 60 * 1_000);
    watch
}

fn answered_lock_wait(
    basis: &NativeProjection<'_>,
    output: &NativeProjection<'_>,
    episode: DiagnosticEpisode,
    at: &str,
) -> DiagnosticRevision {
    let references =
        (0..output.records().len()).map(|position| output.reference(position).unwrap()).collect::<Vec<_>>();
    let rows = references
        .iter()
        .zip(output.records())
        .map(|(reference, row)| {
            let TelemetryRecord::Activity(observation) = &row.row().record else { panic!() };
            DiagnosticActivityRow { reference, observation }
        })
        .collect::<Vec<_>>();
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source().target.clone(),
        input: basis.original().clone(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode],
    };
    analyze_diagnostic_blocking(output.source(), output.original(), &rows, &checkpoint, at, None)
        .unwrap()
        .revisions
        .into_iter()
        .find(|revision| matches!(revision.episode.signal, DiagnosticSignal::LockWait { .. }))
        .unwrap()
}
async fn history(episode: DiagnosticEpisode, sequence: u64) -> EvidenceCapture {
    let revision = DiagnosticRevision::between(None, episode, "2020-01-01T12:00:20Z").unwrap().unwrap();
    history_revision(revision, sequence).await
}
async fn history_revision(revision: DiagnosticRevision, sequence: u64) -> EvidenceCapture {
    history_revisions(vec![revision], sequence).await
}
/// The incidents of one poll, all of the same scope.
async fn history_revisions(revisions: Vec<DiagnosticRevision>, sequence: u64) -> EvidenceCapture {
    let checkpoint = active_checkpoint(&revisions);
    let first = &revisions[0];
    let source = CollectionDescription {
        target: first.episode.scope.target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent: checkpoint.input.clone(),
            step_id: digest(b"incident-context-original-step"),
            analyzed_at: first.analyzed_at.clone(),
            records: revisions.len() as u32,
            checkpoint_records: 1,
            scope_bindings: [(first.episode.scope.binding_key().unwrap(), first.episode.scope.clone())].into(),
        }),
    };
    let rows = revisions.into_iter().map(|revision| {
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            DIAGNOSTICS_SOURCE,
            revision.id.clone(),
            culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
        ))
    });
    retained(source, rows.chain([TelemetryRecord::DiagnosticCheckpoint(checkpoint)]).collect(), sequence).await
}
// The immutable revision is history; only the model's current working episodes belong in the private checkpoint.
fn active_checkpoint(revisions: &[DiagnosticRevision]) -> DiagnosticCheckpointPart {
    let latest = &revisions[revisions.len() - 1].episode;
    let episodes = revisions.iter().map(|revision| revision.episode.clone());
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: latest.scope.target.clone(),
        input: latest.latest.capture_ref(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: episodes.filter(DiagnosticEpisode::retained_in_checkpoint).collect(),
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    assert!(checkpoint.is_valid(), "the canonical fixture must respect working-set retirement");
    checkpoint
}
/// The only incident of these originals. The part that names somebody can't be used, so it blames nobody.
#[track_caller]
/// Without the row that opened it, nobody knows who took part.
fn without_its_opening(captures: &[&EvidenceCapture]) {
    let incident = without(CasePart::Opening, captures);
    assert!(incident.case.participants.is_empty());
    assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
}
/// The row that opened it still says who keeps the old rows.
fn without_a_tempdb_answer(captures: &[&EvidenceCapture]) {
    only_the_retainer(&without(tempdb_answer(), captures));
}
fn without(part: CasePart, captures: &[&EvidenceCapture]) -> DerivedIncident {
    let mut diagnosis = project(captures, vec![]).unwrap();
    diagnosis.validate().unwrap();
    let incident = diagnosis.incidents.pop().unwrap();
    assert!(diagnosis.incidents.is_empty());
    assert!(goes_without(&incident, part), "{:?}", incident.entry.reasons);
    assert!(incident.blames_no_statement());
    incident
}
fn tempdb_answer() -> CasePart<'static> {
    CasePart::LaterAnswer(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors).without_answer())
}
fn goes_without(incident: &DerivedIncident, part: CasePart) -> bool {
    let says = part.missing(&DeliveryProblem::Integrity.error());
    incident.entry.reasons.iter().any(|reason| reason.source() == Some(&says))
}
fn project(captures: &[&EvidenceCapture], issues: Vec<DerivedContextIssue>) -> Result<DerivedDiagnosis> {
    project_at(captures, issues, "2020-01-01T12:01:00Z")
}
fn project_at(
    captures: &[&EvidenceCapture],
    issues: Vec<DerivedContextIssue>,
    recorded_at: &str,
) -> Result<DerivedDiagnosis> {
    let originals = captures.iter().map(|capture| capture.verified_original()).collect::<Result<Vec<_>>>()?;
    let borrowed = originals.iter().collect::<Vec<_>>();
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "incident-context-policy-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )?
    .analyze_originals(
        &borrowed,
        recorded_at,
        &DerivedDisplayContext { connection_alias: "saved-route".into(), environment: None, database_name: None },
        issues,
    )
}

/// The read of the pages that the tasks of this poll waited for. Only such a read opens an incident about a task.
fn read_for(poll: &NativeProjection<'_>, mut pages: CollectionDescription) -> CollectionDescription {
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageWaitTargetsScope {
                original_activity,
                ..
            })),
        ..
    } = &mut pages.observation
    else {
        panic!()
    };
    *original_activity = Some(poll.reference(0).unwrap().capture_ref());
    pages
}

fn task_episode(original: &NativeProjection<'_>, page: &NativeProjection<'_>) -> DiagnosticEpisode {
    let TelemetryRecord::Activity(waiter) = &original.records()[0].row().record else { panic!() };
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::PageWait(point),
            )),
        ..
    }) = &page.records()[0].row().record
    else {
        panic!()
    };
    let task = point.task_wait.as_ref().unwrap();
    let parent = original.reference(0).unwrap();
    let page_reference = page.reference(0).unwrap();
    DiagnosticEpisode::start(
        original.source().diagnostic_scope().unwrap(),
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
            key: waiter.key.clone(),
            statement_identity: waiter.statement_identity.clone().unwrap(),
            parent: Box::new(parent),
            page: Box::new(page_reference.clone()),
            task: Box::new(task.clone()),
            database_writable: Some(true),
        })),
        culprit_model::UtcInstant::parse(&task.observed_at).unwrap(),
        page_reference,
    )
    .unwrap()
}

#[tokio::test]
async fn each_reopened_task_prerequisite_checks_the_native_role_before_a_holder_report_exists() {
    let input = crate::capture_fixtures::page_task_holders::page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let activity = retained(input.activity_source, input.activity_rows, 850_021).await;
    let original = activity.verified_original().unwrap();
    let pages = retained(read_for(&original, input.page_source), input.page_rows, 850_022).await;
    let page = pages.verified_original().unwrap();
    let authentic = task_episode(&original, &page);
    assert!(authentic.report.is_none());
    let mut substituted = authentic.signal.clone();
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
        database_writable, ..
    })) = &mut substituted
    else {
        panic!()
    };
    *database_writable = database_writable.map(|writable| !writable);
    let forged = DiagnosticEpisode::start(
        authentic.scope.clone(),
        substituted,
        authentic.first_seen_at.clone(),
        authentic.first.clone(),
    )
    .unwrap();
    let roster = crate::fixture_admission::fixture_roster();
    let mut accepted = Vec::new();
    for (name, selected) in [("activity", &original), ("page", &page)] {
        let inputs = [selected];
        let replay = IncidentExplanations::new(&inputs);
        replay.for_episode_in(&authentic, roster).unwrap();
        match replay.for_episode_in(&forged, roster) {
            Ok(_) => accepted.push(name),
            Err(error) => {
                assert_eq!(error.detail, culprit_model::error_detail::DeliveryProblem::Integrity.error().detail)
            }
        }
    }
    assert!(accepted.is_empty(), "reopened captures accepted a different role: {accepted:?}");
}

#[tokio::test]
async fn task_point_incident_uses_its_authenticated_activity_parent_for_the_victim_and_never_a_later_actor() {
    let mut input =
        crate::capture_fixtures::page_task_holders::page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let TelemetryRecord::Activity(waiter) = &mut input.activity_rows[0] else { panic!() };
    native_caller(waiter);
    let changed_source = input.activity_source.clone();
    let mut changed_records = input.activity_rows.clone();
    let activity = retained(input.activity_source, input.activity_rows, 850_001).await;
    let original = activity.verified_original().unwrap();
    let pages = retained(read_for(&original, input.page_source), input.page_rows, 850_002).await;
    let page = pages.verified_original().unwrap();
    let TelemetryRecord::Activity(waiter) = &original.records()[0].row().record else { panic!() };
    let parent = original.reference(0).unwrap();
    let episode = task_episode(&original, &page);
    let mut wrong_statement = episode.signal.clone();
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
        statement_identity, ..
    })) = &mut wrong_statement
    else {
        panic!()
    };
    *statement_identity = NativeIdentity::new("another-statement-in-the-same-native-request");
    let wrong_episode = DiagnosticEpisode::start(
        episode.scope.clone(),
        wrong_statement,
        episode.first_seen_at.clone(),
        episode.first.clone(),
    )
    .unwrap();
    let replay = |point: &DiagnosticEpisode| {
        IncidentExplanations::new(&[&original]).for_episode_in(point, crate::fixture_admission::fixture_roster())
    };
    replay(&episode).unwrap();
    assert!(replay(&wrong_episode).is_err());
    let revisions = history(episode, 850_003).await;
    let output = project(&[&revisions, &activity, &pages], vec![]).unwrap();
    let incident = &output.incidents[0];
    let affected = incident.only(Role::Affected);
    assert_eq!(affected.receipts().collect::<Vec<_>>(), [&parent]);
    assert_eq!(affected.actor, Some(DerivedActor::Activity(waiter.key.clone())));
    assert_native_caller(affected);
    assert!(incident.others().is_empty());
    assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
    let wrong_revision = history(wrong_episode, 850_004).await;
    without_its_opening(&[&wrong_revision, &activity, &pages]);
    let missing = project(&[&revisions, &pages], vec![DerivedContextIssue::MissingOriginal]).unwrap();
    assert!(missing.incidents[0].case.participants.is_empty());
    let TelemetryRecord::Activity(changed) = &mut changed_records[0] else { panic!() };
    changed.key.session.generation = "a-different-native-login".into();
    let changed = retained(changed_source, changed_records, 850_001).await;
    without_its_opening(&[&revisions, &changed, &pages]);
}

async fn temporary(
    state: SourceState,
) -> (EvidenceCapture, EvidenceCapture, DiagnosticEpisode, TemporaryResourceAnswer) {
    let (source, records) = crate::capture_fixtures::temporary_resources::temporary_resource_basis();
    let basis = retained(source, records, 860_001).await;
    let original = basis.verified_original().unwrap();
    let references =
        (0..original.records().len()).map(|position| original.reference(position).unwrap()).collect::<Vec<_>>();
    let rows = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record })
        .collect::<Vec<_>>();
    let observed =
        observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], "2020-01-01T12:00:02Z")
            .unwrap();
    let episode =
        observed.checkpoint.episodes.into_iter().next().unwrap().finish_original_observation_planning().unwrap();
    let focus = episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        .unwrap()
        .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &original.source().snapshot_read_context().unwrap())
            .unwrap();
    let (source, mut records) =
        crate::capture_fixtures::temporary_resources::temporary_resource_result(&focus, &execution, state);
    for record in &mut records {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(task),
                )),
            ..
        }) = record
        else {
            panic!()
        };
        if let Some(request) = &mut task.request {
            native_caller(request);
        }
    }
    let result = retained(source, records, 860_002).await;
    let observed = result.verified_original().unwrap();
    let result_refs =
        (0..observed.records().len()).map(|position| observed.reference(position).unwrap()).collect::<Vec<_>>();
    let rows =
        result_refs.iter().zip(observed.records()).map(|(reference, row)| (reference, row.row())).collect::<Vec<_>>();
    let SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(answer)) = focus
        .answer_from_originals(
            original.source(),
            original.records()[0].row(),
            observed.source(),
            observed.original(),
            &rows,
        )
        .unwrap()
    else {
        panic!("expected TemporaryResources")
    };
    let answer = *answer;
    let episode = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap();
    (basis, result, episode, answer)
}
fn answered(episode: DiagnosticEpisode, answer: TemporaryResourceAnswer) -> DiagnosticEpisode {
    let focus = episode
        .source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        .unwrap()
        .unwrap();
    episode
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(Box::new(answer)))),
            },
        )
        .unwrap()
}

#[tokio::test]
async fn detached_tempdb_task_receipts_preserve_one_native_row_per_position() {
    let (_, _, _, answer) = temporary(SourceState::Collected).await;
    assert!(answer.is_valid());
    assert_eq!(answer.checked_task_contexts.len(), 2);
    let first = &answer.checked_task_contexts[0];

    let mut collision = answer.clone();
    collision.checked_task_contexts[1].row_ordinal = first.row_ordinal;
    assert!(collision.checked_task_contexts[1].is_valid());
    assert!(!collision.is_valid());

    let mut same_task = answer.clone();
    same_task.checked_task_contexts[1].native_key = first.native_key.clone();
    assert!(!same_task.is_valid());

    let mut same_record = answer.clone();
    same_record.checked_task_contexts[1].record_id = first.record_id.clone();
    assert!(!same_record.is_valid());

    let mut foreign = answer.clone();
    let culprit_protocol::NativeRecordIdentity::Operational { source, .. } =
        &mut foreign.checked_task_contexts[0].native_key
    else {
        panic!()
    };
    *source = culprit_core::source_id::CURRENT_REQUEST_MEMORY.into();
    assert!(foreign.checked_task_contexts[0].is_valid());
    assert!(!foreign.is_valid());

    let mut reordered = answer;
    reordered.checked_task_contexts.swap(0, 1);
    assert!(!reordered.is_valid());
}

#[tokio::test]
async fn completed_tempdb_answer_retains_only_its_exact_checked_native_requests_as_candidates() {
    for state in [SourceState::Collected, SourceState::Partial] {
        let (basis, result, episode, answer) = temporary(state).await;
        let checked = answer.checked_task_contexts.clone();
        assert!(!checked.is_empty());
        let data_context = result.source().snapshot_read_context().unwrap();
        assert_eq!(data_context.partition, SourcePartition::Target);
        assert_eq!(data_context.database_writable, None);
        assert_ne!(data_context, answer.result_context);
        assert_eq!(result.source().observation.execution_context(), Some(&answer.result_context));
        let revisions = history(answered(episode, answer), 860_003).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        let incident = &output.incidents[0];
        // Both tasks are of one request. The other participant is the session that keeps the old rows.
        let participant = incident.only(Role::Contributor);
        assert_eq!(incident.others().len(), 2);
        assert!(incident.with(Role::Affected).is_empty(), "an old cleanup boundary does not identify a victim query");
        assert_eq!(incident.case.status, DerivedAttributionStatus::CandidatesOnly);
        assert!(!participant.is_responsible(), "task counters never prove which statement took the pages");
        let receipts = participant.receipts().collect::<Vec<_>>();
        assert!(checked.iter().all(|task| receipts.contains(&task)), "{receipts:?}");
        assert!(receipts.iter().all(|receipt| checked.contains(receipt)), "{receipts:?}");
        assert_native_caller(participant);
        assert!(participant.statements.iter().all(|known| known.statement().identity.is_some()));
        assert_eq!(incident.entry.analysis, DiagnosticAnalysisStatus::Recorded);
        let missing = project(&[&revisions, &basis], vec![DerivedContextIssue::MissingOriginal]).unwrap();
        only_the_retainer(&missing.incidents[0]);
        assert!(!missing.incidents[0].entry.reasons.is_empty());
    }
}

#[tokio::test]
async fn a_full_task_roster_cannot_back_an_answer_that_omits_a_checked_request_or_changes_coverage() {
    let (basis, result, episode, answer) = temporary(SourceState::Collected).await;
    assert_eq!(answer.checked_task_context_count, 2);
    let mut omitted = answer.clone();
    omitted.checked_task_context_count -= 1;
    omitted.checked_task_contexts.pop();
    let mut partial = answer;
    partial.source_state = SourceState::Partial;
    for (index, forged) in [omitted, partial].into_iter().enumerate() {
        assert!(forged.is_valid(), "the mismatch requires the independently reopened result");
        let revisions = history(answered(episode.clone(), forged), 860_011 + index as u64).await;
        // A self-consistent saved claim must agree with the complete original roster.
        without_a_tempdb_answer(&[&revisions, &basis, &result]);
    }
}

#[tokio::test]
async fn reopened_task_allocations_and_checked_requests_do_not_depend_on_the_cleanup_body() {
    use culprit_mssql::source_read::temporary::{TemporaryResourceContribution, TemporaryResourceMechanism};

    let (_, result, episode, answer) = temporary(SourceState::Collected).await;
    let original = result.verified_original().unwrap();
    let replay = |answer| {
        let saved = answered(episode.clone(), answer);
        IncidentExplanations::new(&[&original]).for_episode_in(&saved, crate::fixture_admission::fixture_roster())
    };
    assert_eq!(replay(answer.clone()).unwrap().taking_part().entries.len(), 1, "both tasks are of one request");

    let mut omitted = answer.clone();
    omitted.checked_task_context_count -= 1;
    omitted.checked_task_contexts.pop();
    let mut count = answer.clone();
    count.observed_tasks += 1;
    let mut allocations = answer.clone();
    let user = TemporaryResourceMechanism::UserAllocations;
    let contribution = allocations.contributions.iter_mut().find(|row| row.mechanism() == user).unwrap();
    assert_eq!(contribution.evidence().len(), 2);
    *contribution = TemporaryResourceContribution::Unresolved { mechanism: user };
    let mut deallocations = answer;
    let internal = TemporaryResourceMechanism::InternalAllocations;
    let contribution = deallocations.contributions.iter_mut().find(|row| row.mechanism() == internal).unwrap();
    assert!(contribution.evidence().is_empty());
    *contribution = TemporaryResourceContribution::Observed {
        mechanism: internal,
        observations: 2,
        evidence: deallocations.checked_task_contexts.clone(),
    };
    let mut accepted = Vec::new();
    for (claim, changed) in [
        ("checked requests", omitted),
        ("population", count),
        ("user allocations", allocations),
        ("deallocations", deallocations),
    ] {
        assert!(changed.is_valid());
        if replay(changed).is_ok() {
            accepted.push(claim);
        }
    }
    assert!(accepted.is_empty(), "a saved claim contradicted the authenticated task rows: {accepted:?}");
}

#[tokio::test]
async fn tempdb_answer_cannot_promote_an_unchecked_or_missing_request_by_asserting_a_checked_row_reference() {
    let (basis, result, episode, mut answer) = temporary(SourceState::Partial).await;
    let original = result.verified_original().unwrap();
    let position = original
        .records()
        .iter()
        .position(|row| {
            matches!(&row.row().record,
        TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::TaskSpace(task))), .. })
        if task.request_context()!=TaskRequestContext::CheckedAtBounds)
        })
        .unwrap();
    answer.checked_task_context_count = 1;
    answer.checked_task_contexts = vec![original.reference(position).unwrap()];
    assert!(answer.is_valid(), "structural reference membership alone is not native request qualification");
    let revisions = history(answered(episode, answer), 860_004).await;
    without_a_tempdb_answer(&[&revisions, &basis, &result]);
}

#[tokio::test]
async fn a_missing_first_task_row_does_not_hide_an_independently_authenticated_checked_peer() {
    let (basis, result, episode, answer) = temporary(SourceState::Collected).await;
    let checked = answer.checked_task_contexts.clone();
    assert_eq!(checked.len(), 2);
    let fixture = Fixture::with_sequence(
        result.source().clone(),
        result.records().iter().map(|row| row.row().record.clone()).collect(),
        860_002,
    )
    .await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let partial = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!partial.is_read_complete());
    let revisions = history(answered(episode.clone(), answer.clone()), 860_005).await;
    let output = project(&[&revisions, &basis, &partial], vec![]).unwrap();
    assert!(!output.description.input_read_complete);
    let incident = &output.incidents[0];
    let visible = incident.only(Role::Contributor);
    assert_eq!(visible.receipts().collect::<Vec<_>>(), [&checked[1]]);
    assert_native_caller(visible);
    assert!(!visible.is_responsible());

    // The visible peer's allocation is still conclusive even if another row is missing.
    use culprit_mssql::source_read::temporary::{TemporaryResourceContribution, TemporaryResourceMechanism};
    let mut hidden = answer;
    let mechanism = TemporaryResourceMechanism::UserAllocations;
    *hidden.contributions.iter_mut().find(|row| row.mechanism() == mechanism).unwrap() =
        TemporaryResourceContribution::Unresolved { mechanism };
    assert!(hidden.is_valid());
    let forged = history(answered(episode, hidden), 860_006).await;
    without_a_tempdb_answer(&[&forged, &basis, &partial]);
}

#[tokio::test]
async fn request_memory_candidates_preserve_native_session_context_without_bypassing_mars_refusal() {
    for (case, expected) in [(GrantOutputCase::Qualified, 1), (GrantOutputCase::NegativeMarsPeer, 0)] {
        let (source, mut records) = crate::capture_fixtures::grant_output::grant_output_evidence(case);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
                )),
            ..
        }) = &mut records[0]
        else {
            panic!()
        };
        native_caller(grant.request.as_mut().unwrap());
        let captured = retained(source, records, 870_001).await;
        let original = captured.verified_original().unwrap();
        let position = original.records().iter().position(|row| matches!(&row.row().record,
            TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::ExecutionGrant(grant))), .. }) if grant.state==ExecutionGrantState::Waiting)).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let explanation = request_memory(
            &original,
            position,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            &roster,
        )
        .unwrap();
        let contributors = explanation.with(Role::Contributor);
        assert_eq!(contributors.len(), expected, "{case:?}");
        for contributor in contributors {
            assert_native_caller(contributor);
            assert!(contributor.is_supported());
        }
    }
}

#[tokio::test]
async fn holder_candidates_retain_the_same_native_caller_but_task_only_points_do_not_invent_one() {
    for (case, expected) in [(PageTaskHolderCase::QualifiedBoth, 1), (PageTaskHolderCase::TaskOnly, 0)] {
        let (source, mut records) = crate::capture_fixtures::page_task_holders::page_task_holder_evidence(case);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::PageTaskHolders(holder),
                )),
            ..
        }) = &mut records[0]
        else {
            panic!()
        };
        for point in [&mut holder.before, &mut holder.after] {
            if let Some(request) = &mut point.holder.request {
                native_caller(request);
            }
        }
        let captured = retained(source, records, 880_001).await;
        let original = captured.verified_original().unwrap();
        // Each of the two looks names whom it found. The case joins them.
        let case_of_both = judged(&holders(&original, 0).unwrap());
        let holders = case_of_both.with(Role::Holder);
        assert_eq!(holders.len(), expected);
        assert_eq!(case_of_both.others().len(), expected);
        for holder in holders {
            assert_native_caller(holder);
            assert!(
                holder.is_responsible(),
                "SQL Server named the task, and the page is held only while its statement works"
            );
        }
    }
}

#[tokio::test]
async fn selected_writers_keep_native_caller_context_as_candidates_even_when_target_writes_are_proven() {
    for case in [PageWriterCase::TargetWriter, PageWriterCase::MissingRequest, PageWriterCase::ChangedRequest] {
        let (source, mut records) = crate::capture_fixtures::page_writers::page_writer_evidence(case);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::PageWaitWriters(observation),
                )),
            ..
        }) = &mut records[0]
        else {
            panic!()
        };
        for candidate in &mut observation.candidates {
            if let Some(request) = &mut candidate.request {
                native_caller(request);
            }
        }
        let captured = retained(source, records, 890_001).await;
        let original = captured.verified_original().unwrap();
        let explanation = writers(
            &original,
            0,
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
        )
        .unwrap();
        let entries = &explanation.participants.entries;
        assert_eq!(entries.len(), if case == PageWriterCase::TargetWriter { 2 } else { 0 });
        for participant in entries {
            assert_native_caller(participant);
            assert!(!participant.is_responsible(), "selected object/index writes are not page-latch ownership");
        }
    }
}

#[tokio::test]
async fn compiler_admission_keeps_canonical_ownership_limits_without_naming_gateway_rows() {
    let (source, records) = crate::capture_fixtures::investigations::compiler_admission::compiler_admission_evidence();
    let captured = retained(source, records, 900_001).await;
    let original = captured.verified_original().unwrap();
    assert!(compilation(&original, original.records().len()).is_err());
    let explanation = compilation(&original, 0).unwrap();
    let [waiter] = explanation.participants.entries.as_slice() else { panic!("only the request that waited") };
    assert_eq!(waiter.receipts().collect::<Vec<_>>(), [&original.reference(0).unwrap()]);
    assert!(waiter.is(Role::Affected) && waiter.sql().is_some());
    let gateway = compilation(&original, 1).unwrap();
    assert!(gateway.participants.is_empty());
    assert!(explanation.limitations.contains(&culprit_model::message!("view.compiler_admission.limit.ownership")));
    assert!(explanation.limitations.contains(&culprit_model::message!("view.compiler_admission.limit.clock")));
    assert!(!explanation.claimed().is_empty());
    assert!(explanation.action.is_some());
    assert!(explanation.verify.is_some());
}

#[tokio::test]
async fn current_request_work_preserves_native_coverage_limits_without_inventing_a_plan_reuse_cause() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
    let captured = retained(source, records, 910_001).await;
    let original = captured.verified_original().unwrap();
    let read = CapturedRows::<culprit_core::Observation>::reconstruct(&original).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&original.source().target.engine()).unwrap();
    let LocalSnapshotReport::CurrentRequestWork(report) =
        culprit_core::retained_synthesis::operational_reports::explain_in(
            Kind::CurrentRequestWork,
            &read,
            owner,
            &roster,
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(current_work(&original, original.records().len(), owner, &roster).is_err());
    let other = culprit_portable_roster::engine_ids::SQLITE;
    let excluding = culprit_portable_roster::builtin_subset(std::slice::from_ref(&other)).unwrap();
    assert!(current_work(&original, 0, owner, &excluding).is_err());
    assert!(current_work(&original, 0, roster.require(&other).unwrap(), &roster).is_err());
    let explanation = current_work(&original, 0, owner, &roster).unwrap();
    assert!(!report.limitations.is_empty());
    assert_eq!(explanation.limitations, report.limitations.iter().map(|text| text.message()).collect::<Vec<_>>());
    // The poll that saw the request never has its statement. The read about its work does.
    let request = explanation.only(Role::Affected);
    assert_eq!(request.session_id().as_deref(), Some(report.entries[0].actor.session.id.as_str()));
    assert_eq!(request.sql(), Some(&report.entries[0].statement));
    assert_eq!(explanation.participants.entries.len(), 1);
    assert_eq!(judged(&explanation).verdict.status, DerivedAttributionStatus::Unestablished);
}

#[tokio::test]
async fn archived_long_request_uses_the_timer_of_its_own_disk_temporary_stage() {
    let (source, mut records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
    let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(point),
    )) = &mut row.body
    else {
        panic!()
    };
    let MysqlStageObservation::Observed { event } = &mut point.work.stage else { panic!() };
    event.event_name = "stage/sql/Converting HEAP to Aria".into();
    event.timer_wait_ps = Some(Counter::new(250_000_000_000));
    row.key = point.key().unwrap();
    let captured = retained(source, records, 910_002).await;
    let original = captured.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&original.source().target.engine()).unwrap();
    let explanation = current_work(&original, 0, owner, &roster).unwrap();
    let measured =
        t!("view.current_request_work.stage.disk_temp_timed", elapsed = culprit_model::format::duration(250.0));
    assert!(explanation.claimed().contains(&measured));
    assert!(explanation.others().is_empty(), "what a request did names nobody who made it slow");
}

mod execution_profiles;
mod profile_reuse;
mod workers;

mod output_blocking;
mod output_grant;
mod row_lock;

#[cfg(feature = "mssql-native-tests")]
mod native_mssql_late_text;
#[cfg(feature = "mssql-native-tests")]
mod native_mssql_output_retention;
#[cfg(feature = "mssql-native-tests")]
mod native_mssql_readable_secondary;
#[cfg(feature = "mssql-native-tests")]
mod native_parallel_operator;
#[cfg(feature = "mssql-native-tests")]
mod native_serial_tvp;
#[cfg(feature = "mssql-native-tests")]
mod native_worker_starvation;

mod mysql_metadata_context;

#[cfg(feature = "postgres-native-tests")]
mod native_commit_pipeline;
#[cfg(feature = "postgres-native-tests")]
mod native_output_blocking;
#[cfg(feature = "postgres-native-tests")]
mod native_transaction_metadata;

use crate::checks_synthesis::test_support::mssql_explanations::{compilation, holders, request_memory, writers};
