//! Owned native TABLE tickets -> production deep reader -> unchanged canonical originals -> builtin Gold.
//! The answer is recorded manually because the recipe remains Unqualified; no admission is fabricated.

use super::*;
use crate::{Provider, TelemetryRequest};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_core::facts::EngineFact;
use culprit_model::limits::OperationGuard;
use culprit_model::{
    blocking::{MetadataQueueIssue, MetadataQueueStatus},
    derived_diagnosis::DerivedAttributionStatus,
    error::Result,
    error_detail::CollectionStop,
};
use culprit_mysql_knowledge::{
    reads::capture::blocking::{METADATA_MAX_QUERIES, QUERIES_BY_NAME},
    source_question::MysqlQuestion,
};
use culprit_mysql_provider::native_test_support::{self as owned, BlockingFixture};
use culprit_native_collector::collector::{
    analytical::test_support::native_capture::{Captured, OwnedCaptures},
    capture::SourceFactory,
    outbox::CompletedCaptureBudget,
    synthesis::{SynthesisInput, SynthesisRequest},
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, DiagnosticLifecycle, blocking::queue::MetadataQueueEvidence,
    collector_fleet::ActivityPolicy,
};
use std::{
    future::Future,
    mem::{size_of, size_of_val},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
/// What the question sends here. One request waits in front of the one that it's about, nobody waits in `GET_LOCK()`, and
/// every lock has a session, so nobody asks for the name of a prepared transaction.
const SENT: u32 = METADATA_MAX_QUERIES - QUERIES_BY_NAME - 1;
/// It still answers without the texts, which take two queries, and without the locks of the request in front, which take
/// four. With one query less it proves nothing.
const TOO_FEW: u32 = SENT - 2 - 4 - 1;
struct Factory(Arc<dyn Provider>);
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        crate::capture_fixture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0.as_telemetry().expect("MySQL can be observed").telemetry_source(TelemetryRequest::Ordinary(request))
    }
}
#[tokio::test]
#[ignore = "requires existing nonce-owned MySQL8.4/MariaDB11.8 supervisor, already-enabled native current/MDL instruments and private safety receipt directory"]
async fn owned_metadata_ticket_context_retains_three_native_actors_canonical_eof_and_candidate_only_gold_with_ended_refusal()
 {
    BlockingFixture::run(|fixture| {
        Box::pin(async move {
            let work = prove(fixture);
            assert!(size_of_val(&work) <= 64 * 1024, "actual owned deep proof future exceeds64KiB");
            Box::pin(work).await.unwrap();
        })
    })
    .await;
}
async fn prove(fixture: &mut BlockingFixture) -> Result<()> {
    let cancellation = fixture.cancellation.clone();
    active(&cancellation)?;
    let native_cancel =
        crate::registry::mysql_server_tests::cancellation_receipt(Box::pin(fixture.source_cancellation()).await);
    eprintln!("owned metadata context phase: observe prerequisites and prepare three actors");
    Box::pin(fixture.prepare_metadata_context()).await?;
    Box::pin(fixture.wait_for_metadata_context(Duration::from_millis(WaitLimit::WAIT.lasts_ms))).await?;
    let provider: Arc<dyn Provider> =
        Arc::from(crate::registry::registration(culprit_mysql_knowledge::ID)?.open(&fixture.specification)?);
    let mut captures = OwnedCaptures::new()?;
    eprintln!("owned metadata context phase: actual baseline");
    let basis = capture(&mut captures, provider.clone(), CollectionSelection::plain_activity(), &cancellation).await?;
    let (episode, focus) = original_question(&basis, fixture.metadata_victim_id())?;
    let execution = SourceReadExecutionScope::from_context(focus.question, &basis.activity_context()?)?;
    let selection = CollectionSelection::SourceRead { focus: focus.clone(), execution: Box::new(execution) };
    eprintln!("owned metadata context phase: deep capture and native proof");
    let selected = capture(&mut captures, provider.clone(), selection.clone(), &cancellation).await?;
    owned::write_receipt("metadata-ticket-observed.json",&serde_json::json!({
        "assertions_passed":false,"purpose":"actual original/source facts before required native candidate and Gold assertions",
        "basis":{"manifest":basis.manifest,"records":basis.records},
        "selected":{"manifest":selected.manifest,"records":selected.records},
        "fixture":fixture.metadata_fixture_accounting(),"native_cost_qualified":false
    })).expect("the receipt of the original facts can be written");
    let answer = Box::new(native_answer(&basis, &selected, &focus)?);
    require_native_context(fixture, &selected, &answer)?;
    eprintln!("owned metadata context phase: refusal with too few queries");
    active(&cancellation)?;
    let strict = Box::pin(crate::registry::mysql_server_tests::strict_refusal(
        &fixture.specification,
        &selected.manifest.request,
        TOO_FEW,
    ))
    .await?;
    eprintln!("owned metadata context phase: release original actors and capture ended refusal");
    Box::pin(fixture.release_and_complete()).await;
    let ended = capture(&mut captures, provider, selection, &cancellation).await?;
    let ended_answer = Box::new(native_answer(&basis, &ended, &focus)?);
    assert_eq!(ended.records.len(), 0, "the wait has ended");
    let MetadataQueueEvidence { candidates, cascades, .. } = &ended_answer.evidence;
    assert!(candidates.is_empty() && cascades.is_empty(), "nobody waits any more: {candidates:?} {cascades:?}");
    assert!(ended.manifest.source_queries <= METADATA_MAX_QUERIES, "{} queries", ended.manifest.source_queries);
    assert_eq!(ended.manifest.request.budget.max_queries, METADATA_MAX_QUERIES);
    for original in [&basis, &selected, &ended] {
        active(&cancellation)?;
        Box::pin(captures.verify_retained(original)).await?;
    }
    eprintln!("owned metadata context phase: source-free canonical reopening and builtin Gold");
    let input = reopen(&captures, [&basis, &selected, &ended], &cancellation).await?;
    let positive = Box::pin(gold(&input, &episode, &focus, &answer, 993001)).await?;
    verify_gold(fixture, &positive, &selected, &answer, true)?;
    let negative = Box::pin(gold(&input, &episode, &focus, &ended_answer, 993002)).await?;
    verify_gold(fixture, &negative, &ended, &ended_answer, false)?;
    for original in [&basis, &selected, &ended] {
        Box::pin(captures.verify_retained(original)).await?;
    }
    owned::write_receipt("metadata-ticket-context.json",&serde_json::json!({
        "assertions_passed":true,"basis":{"manifest":basis.manifest,"records":basis.records},
        "selected":{"manifest":selected.manifest,"records":selected.records,"answer":answer},
        "ended":{"manifest":ended.manifest,"records":ended.records,"answer":ended_answer},
        "gold":positive,"ended_gold":negative,"fixture":fixture.metadata_fixture_accounting(),
        "source_queries_including_setup":[basis.manifest.source_queries,selected.manifest.source_queries,ended.manifest.source_queries],
        "source_query_allowances_including_setup":[basis.manifest.request.budget.max_queries,METADATA_MAX_QUERIES,METADATA_MAX_QUERIES],"strict_metrics":strict,
        "shared_native_read_cancellation_control":native_cancel,"manual_recorded_answer":true,
        "builtin_pipeline_and_rules":true,"controller_native_admission":false,"measured_cpu":null,"cost_qualification":false,
        "pending_blocker_pointer_exposed":false,"established_sandwich":false,"source_originals_rebound":false,
        "canonical_empty_ended_original":true,"post_retirement_analysis_native_queries":0
    })).expect("the receipt of the whole proof can be written");
    Ok(())
}
fn request(selection: CollectionSelection) -> Result<CollectionRequest> {
    let mut request =
        CollectionRequest { subject: CollectionSubject::Database, selection, budget: CollectionBudget::default() };
    let registration = crate::registry::registration(culprit_mysql_knowledge::ID)?;
    let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(&request));
    let recipe = recipe.expect("MySQL has a recipe for this read");
    if matches!(&request.selection, CollectionSelection::SourceRead { .. }) {
        assert_eq!(
            (recipe.id.as_str(), recipe.budget.max_queries),
            ("mysql.metadata-lock-context", METADATA_MAX_QUERIES)
        );
        assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    }
    request.budget = request.budget.intersection(&recipe.budget);
    request.budget.page_rows = 1;
    request.validate()?;
    Ok(request)
}
async fn capture(
    captures: &mut OwnedCaptures,
    provider: Arc<dyn Provider>,
    selection: CollectionSelection,
    cancellation: &CancellationToken,
) -> Result<Box<Captured>> {
    active(cancellation)?;
    let captured =
        Box::new(
            Box::pin(captures.capture("owned-metadata-context", request(selection)?, cancellation, move |_| {
                Factory(provider.clone())
            }))
            .await?,
        );
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    let (sent, allowed) = (captured.manifest.source_queries, captured.manifest.request.budget.max_queries);
    assert!((1..=allowed).contains(&sent), "{sent} queries of {allowed}");
    Ok(captured)
}
fn original_question(basis: &Captured, victim: u32) -> Result<(Box<DiagnosticEpisode>, Box<SourceReadFocus>)> {
    let refs = (0..basis.records.len()).map(|position| basis.reference(position)).collect::<Result<Vec<_>>>()?;
    let rows = basis
        .records
        .iter()
        .zip(&refs)
        .map(|(row, reference)| match &row.record {
            TelemetryRecord::Activity(observation) => DiagnosticActivityRow { reference, observation },
            other => panic!("a poll has only rows of activity: {other:?}"),
        })
        .collect::<Vec<_>>();
    let update = observe_diagnostic_activity(
        basis.source()?,
        &basis.capture_ref()?,
        &rows,
        None,
        &ActivityPolicy::default(),
        &chrono::Utc::now().to_rfc3339(),
    )?;
    let mut selected = update.checkpoint.episodes.into_iter().filter(
        |episode| matches!(&episode.signal,DiagnosticSignal::LockWait { key, .. } if key.session.id==victim.to_string()),
    );
    let episode = Box::new(selected.next().expect("the poll starts a case for the wait of the victim"));
    assert!(selected.next().is_none(), "the victim has one wait");
    let (position, row) = basis
        .records
        .iter()
        .enumerate()
        .find(|(_, row)| row.record.native_identity() == episode.first.native_key)
        .expect("the case names a row of the poll");
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
        &episode,
        basis.source()?,
        &basis.reference(position)?,
        row,
    )?
    .expect("the wait leads to the question about the locks of the table");
    Ok((episode, Box::new(focus)))
}
fn native_answer(basis: &Captured, result: &Captured, focus: &SourceReadFocus) -> Result<MetadataLockContextAnswer> {
    let original = basis.records.iter().find(|row| row.record.native_identity() == focus.basis.native_key);
    let original = original.expect("the question is about a row of the poll");
    let refs = (0..result.records.len()).map(|position| result.reference(position)).collect::<Result<Vec<_>>>()?;
    let rows = refs.iter().zip(&result.records).collect::<Vec<_>>();
    let SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(answer)) =
        focus.answer_from_originals(basis.source()?, original, result.source()?, &result.capture_ref()?, &rows)?
    else {
        panic!("expected MetadataLockContext")
    };
    Ok(*answer)
}
fn require_native_context(
    fixture: &BlockingFixture,
    capture: &Captured,
    answer: &MetadataLockContextAnswer,
) -> Result<()> {
    let budget = &capture.manifest.request.budget;
    assert_eq!(
        (capture.manifest.source_queries, budget.max_queries, budget.page_rows),
        (SENT, METADATA_MAX_QUERIES, 1),
        "queries sent, queries allowed, and rows in a page"
    );
    let MetadataQueueEvidence { status, cascades, candidates, issues, .. } = &answer.evidence;
    assert_eq!((*status, cascades.len()), (MetadataQueueStatus::Unavailable, 0), "{issues:?}");
    assert!(issues.contains(&MetadataQueueIssue::PendingBlockerNotExposed), "{issues:?}");
    let [case] = candidates.as_slice() else { panic!("one queue: {candidates:?}") };
    assert_eq!(
        (case.resource.schema.as_str(), case.resource.name.as_str()),
        ("culprit_smoke", fixture.metadata_table())
    );
    assert_eq!(case.affected.session.id, fixture.metadata_victim_id().to_string());
    let (waiter, holder) = (fixture.waiter_id.to_string(), fixture.holder_id.to_string());
    let pending = &case.pending_exclusive;
    assert!(pending.iter().any(|actor| actor.actor.session.id == waiter), "who waits in front: {pending:?}");
    let holders = &case.granted_holders;
    assert!(holders.iter().any(|actor| actor.actor.session.id == holder), "who has the lock: {holders:?}");
    capture.with_activity_frame(|frame| {
        let Some((_, _, EngineFact::Mysql(own))) = frame.source().asked_sessions() else {
            panic!("the read says which sessions it asked for")
        };
        let result = own.metadata_lock_context().expect("the read has the locks of the table");
        let point = result.point(frame).expect("the locks belong to this read");
        assert!(point.subject_matches && point.subject_settled, "the wait is still the one that was asked about");
        assert!(point.snapshot_complete && result.accepts_frame(frame), "the list of locks is whole");
        for id in [fixture.metadata_victim_id(), fixture.waiter_id, fixture.holder_id] {
            let is_its_own = point.tickets.iter().filter(|ticket| ticket.owner_process_id == Some(id.to_string()));
            assert!(
                { is_its_own }.any(|ticket| ticket.is_qualified_actor()),
                "session {id} isn't in the list of locks"
            );
        }
        let has_unknown_lifetime = point.tickets.iter().any(|ticket| {
            ticket.actor.as_ref().is_some_and(|actor| actor != &point.subject)
                && ticket.duration == "TRANSACTION"
                && ticket.transaction.as_ref().is_none_or(|event| !event.is_active())
        });
        let says_so = issues.contains(&MetadataQueueIssue::NativeLifetimeNotRecorded);
        assert!(says_so || !has_unknown_lifetime, "a lock of a transaction that nobody recorded is said: {issues:?}");
        let row = frame
            .rows()
            .find(|row| row.observation.key.session.id == holder)
            .expect("the read has the session with the lock");
        assert!(row.observation.idle && !row.observation.statement.is_available(), "it only has a transaction open");
        Ok(())
    })
}
async fn reopen(
    captures: &OwnedCaptures,
    originals: [&Captured; 3],
    cancellation: &CancellationToken,
) -> Result<SynthesisInput> {
    active(cancellation)?;
    let budget = CompletedCaptureBudget::default();
    let operation = OperationGuard::new(budget.timeout)?;
    captures
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest {
                primary: originals[0].capture_ref()?,
                context: originals[1..].iter().map(|capture| capture.capture_ref()).collect::<Result<_>>()?,
                budget,
            },
            operation.handle(),
            (),
            Ok,
        )
        .await
}
async fn gold(
    input: &SynthesisInput,
    episode: &DiagnosticEpisode,
    focus: &SourceReadFocus,
    answer: &MetadataLockContextAnswer,
    sequence: u64,
) -> Result<DerivedDiagnosis> {
    let recorded = episode
        .clone()
        .enroll_source_read(focus.clone())?
        .transition_source_read(focus, SourceReadStageState::Collecting)?
        .transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(Box::new(answer.clone())))),
            },
        )?;
    let revision = DiagnosticRevision::between(None, recorded, input.recorded_at())?.expect("the case has changed");
    let history = history_revision(revision, sequence).await;
    let history_original = history.verified_original()?;
    let native = input.captures().map(|capture| capture.verified_original()).collect::<Result<Vec<_>>>()?;
    let originals = std::iter::once(&history_original).chain(native.iter()).collect::<Vec<_>>();
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        culprit_core::retained_synthesis::checks_synthesis::BUILTIN_RULES_VERSION,
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )?
    .analyze_originals(&originals, input.recorded_at(), input.display(), vec![])
}
fn verify_gold(
    fixture: &BlockingFixture,
    output: &DerivedDiagnosis,
    selected: &Captured,
    answer: &MetadataLockContextAnswer,
    positive: bool,
) -> Result<()> {
    output.validate()?;
    let [incident] = output.incidents.as_slice() else { panic!("one incident: {:?}", output.incidents) };
    assert!(incident.blames_no_statement(), "{:?}", incident.taking_part());
    assert!(!incident.with(Role::Affected).is_empty(), "{:?}", incident.taking_part());
    // The poll already names who has the lock. That stays, also if the wait is over before anybody asks for more. The
    // session does nothing any more, so nobody knows which of its statements took the lock.
    assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly, "{:?}", incident.taking_part());
    let [victim, waiter, holder] = [fixture.metadata_victim_id(), fixture.waiter_id, fixture.holder_id]
        .map(|session| incident.session(&session.to_string()));
    assert!(victim.is(Role::Affected), "{victim:?}");
    assert!(
        waiter.is(Role::IntermediateBlocker) && !waiter.is(Role::HeadBlocker),
        "it only stands in line: {waiter:?}"
    );
    assert!(holder.is(Role::HeadBlocker), "it has the lock: {holder:?}");
    assert_ne!(incident.entry.lifecycle, DiagnosticLifecycle::Resolved);
    if positive {
        assert!(incident.with(Role::Context).len() >= 2, "{:?}", incident.taking_part());
        assert!(!incident.claimed().is_empty(), "it says what happened");
        assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty(), "it says what helps");
        let is_selected = |entry: &DerivedParticipant| {
            entry.receipts().any(|reference| reference.capture == selected.manifest.capture)
        };
        let is_whole = |entry: &&DerivedParticipant| {
            entry.client.is_some()
                && is_selected(entry)
                && entry.statements.iter().any(|known| known.statement().sql.is_available())
        };
        let affected = incident.with(Role::Affected);
        assert!(affected.iter().any(is_whole), "who waited, with its client and its SQL: {affected:?}");
        for actor in answer
            .evidence
            .candidates
            .iter()
            .flat_map(|case| case.pending_exclusive.iter().chain(&case.granted_holders))
        {
            let its_row =
                |entry: &&DerivedParticipant| entry.actor == Some(DerivedActor::Activity(actor.actor.clone()));
            let others = incident.with(Role::Context);
            let entry = others.into_iter().find(its_row);
            let entry = entry.unwrap_or_else(|| panic!("{actor:?} isn't in {:?}", incident.taking_part()));
            let user = entry.client.as_ref().and_then(|client| client.user.as_ref());
            assert!(user.is_some() && is_selected(entry), "its login, from this read: {entry:?}");
        }
    } else {
        assert_eq!(incident.others().len(), 2, "nobody else is known: {:?}", incident.taking_part());
        let rests_on_it = |entry: &DerivedParticipant| {
            entry.receipts().any(|reference| reference.capture == selected.manifest.capture)
        };
        let named = &incident.taking_part().entries;
        assert!(!named.iter().any(rests_on_it), "the read after the end saw nobody: {named:?}");
    }
    let why = culprit_model::t!("view.metadata_queue.issue.pending_native");
    let reasons = &incident.entry.reasons;
    assert!(reasons.iter().any(|reason| *reason == why), "{reasons:?}");
    Ok(())
}
fn active(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
}
#[test]
fn actual_deep_metadata_proof_future_and_output_are_bounded_without_polling_native_work() {
    fn storage<F: Future>(_: impl FnOnce(&'static mut BlockingFixture) -> F) -> (usize, usize) {
        (size_of::<F>(), size_of::<F::Output>())
    }
    let (future, output) = storage(prove);
    eprintln!("actual owned deep metadata future: body={future},output={output}");
    assert!(future <= 64 * 1024);
    assert!(output <= 256);
}
