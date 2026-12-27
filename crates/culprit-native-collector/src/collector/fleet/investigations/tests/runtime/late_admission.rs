//! A question is prepared first and admitted last. Whatever changes in between decides whether it is sent.
use super::{
    super::{
        source_reads::{archive::Archive, recovery::restart_during},
        support::Meanwhile,
    },
    provenance::owner_events,
    *,
};
use crate::collector::fleet::admission_state::WorkKey;
use culprit_admission::disk::slow::{self, Disk};
use culprit_core::telemetry::DiagnosticInvestigationOutcome;
use std::time::Duration;

type Recovery<'a> = Option<&'a dyn RecoveryStore<NativeRange>>;

/// Takes the question as the fleet does. Its turn isn't saved before the read asks for its admission.
async fn ask(runtime: &mut Runtime) -> (FocusedJob, WorkResult) {
    ask_from(runtime, None).await
}

async fn ask_from(runtime: &mut Runtime, recovery: Recovery<'_>) -> (FocusedJob, WorkResult) {
    let wait = runtime.scheduler.wait_allowed(runtime.started.elapsed(), |_| true);
    runtime.started -= wait;
    let Work::Focused(job) = runtime.scheduler.take_allowed(runtime.started.elapsed(), |_| true).unwrap().unwrap()
    else {
        panic!("the periodic baseline is not due again")
    };
    let backend = &runtime.fixture.backend;
    let admitted = AdmittedBackend::waiting(backend, &mut runtime.scheduler, &runtime.fixture.journal, runtime.started);
    let mut storage = CaptureStorage { outbox: &mut runtime.fixture.outbox, recovery };
    let stop = CancellationToken::new();
    let journal = &runtime.fixture.journal;
    let result = runtime.investigations.execute(backend, &admitted, journal, &mut storage, &job, &stop).await.unwrap();
    assert!(admitted.failure().is_none());
    (job, result)
}

/// The work that would count as possibly running if the collector ended now.
async fn saved_turn(runtime: &Runtime) -> Option<WorkKey> {
    runtime.fixture.journal.scheduler().await.unwrap().unwrap().clock.pending_job
}

#[tokio::test(start_paused = true)]
async fn a_question_that_took_long_to_prepare_is_asked_exactly_once() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    runtime.fixture.backend.meanwhile = Some(Meanwhile::SecondsPass(12));
    let (job, result) = ask(&mut runtime).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    assert_eq!(runtime.native_calls(), [2; 5], "one poll and one question");
    assert_eq!(saved_turn(&runtime).await, Some(WorkKey::Focused { key: job.key.clone() }));
    runtime.finish(result.outcome).await;
    assert_eq!(saved_turn(&runtime).await, None);
    assert!(matches!(runtime.scheduler.focused_state(&job.key).unwrap().status, FocusStatus::Completed { .. }));
}

#[tokio::test(start_paused = true)]
async fn a_question_whose_admission_expired_comes_back_at_once_and_is_asked_exactly_once() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    let of_the_source = async |runtime: &Runtime| {
        let status = runtime.fixture.outbox.status(100, None).await.unwrap();
        status.entries.iter().filter(|entry| entry.request.collection() != TelemetryCollection::Diagnostics).count()
    };
    let captures = of_the_source(&runtime).await;
    runtime.fixture.backend.while_signing_in = Some(Meanwhile::SecondsPass(5));
    let (job, late) = ask(&mut runtime).await;
    assert_eq!(late.event.status, CollectionStatus::Incomplete(CollectionStop::AdmissionExpired));
    assert_eq!(runtime.native_calls()[1..], [1; 4], "only the poll reached the source");
    runtime.finish(late.outcome).await;
    assert_eq!(of_the_source(&runtime).await, captures, "the late try left no capture behind");
    assert_eq!(saved_turn(&runtime).await, None);
    assert!(runtime.scheduler.wait_allowed(runtime.started.elapsed(), |_| true).is_zero());

    runtime.fixture.backend.while_signing_in = None;
    let (again, result) = ask(&mut runtime).await;
    assert_eq!(again.key, job.key);
    assert_eq!(result.event.status, CollectionStatus::Complete);
    assert_eq!(runtime.native_calls()[1..], [2; 4]);
    assert_eq!(of_the_source(&runtime).await, captures + 1, "only the answer");
}

/// It may lose its permission while it is prepared, and once more after its admission was saved.
#[tokio::test(start_paused = true)]
async fn a_question_that_loses_its_permission_before_its_first_statement_sends_nothing() {
    for (meanwhile, expected) in [
        (Meanwhile::RouteChanges, DiagnosticAnalysisIssue::SourceChanged),
        (Meanwhile::PermissionEnds, DiagnosticAnalysisIssue::CostUnqualified),
        (Meanwhile::BudgetShrinks, DiagnosticAnalysisIssue::PolicyChanged),
        (Meanwhile::ShutdownBegins, DiagnosticAnalysisIssue::Interrupted),
    ] {
        for is_admitted in [false, true] {
            let case = format!("{meanwhile:?}, admitted {is_admitted}");
            let mut runtime = Runtime::new().await;
            assert!(runtime.enroll().await);
            let backend = &mut runtime.fixture.backend;
            *if is_admitted { &mut backend.while_signing_in } else { &mut backend.meanwhile } = Some(meanwhile);
            let (_, result) = ask(&mut runtime).await;
            let [_, opened, observed, verified, closed] = runtime.native_calls();
            assert_eq!((observed, verified, opened), (1, 1, closed), "only the poll read anything: {case}");
            assert_eq!(saved_turn(&runtime).await.is_some(), is_admitted, "{case}");
            let events = owner_events(&runtime).await;
            let stopped = events.iter().find_map(|(_, event)| match &event.outcome {
                DiagnosticInvestigationOutcome::Stopped { issue } => Some((issue, event.source_work)),
                _ => None,
            });
            let (issue, source_work) = stopped.unwrap_or_else(|| panic!("{case}: {events:?}"));
            assert_eq!(*issue, expected, "{case}");
            assert!(matches!(source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent), "{case}");
            runtime.finish(result.outcome).await;
            assert_eq!(saved_turn(&runtime).await, None, "{case}");
        }
    }
}

/// The turn is saved, so the next process has to expect that the question was sent. It asks after the time that the
/// read could have taken, and only once.
#[tokio::test(start_paused = true)]
async fn a_question_whose_process_ended_after_its_admission_is_asked_once_by_the_next_one() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    runtime.fixture.backend.while_signing_in = Some(Meanwhile::SecondsPass(4));
    assert!(tokio::time::timeout(Duration::from_secs(2), ask(&mut runtime)).await.is_err());
    let Some(WorkKey::Focused { key }) = saved_turn(&runtime).await else { panic!("its turn is saved") };

    let mut runtime = restart_during(runtime, 1, 0).await;
    let (now, any) = (runtime.started.elapsed(), |_: &FocusedJob| true);
    assert!(runtime.scheduler.wait_allowed(now, any) > Duration::from_secs(5), "it may still run");
    runtime.fixture.backend.while_signing_in = None;
    let poll = runtime.fixture.backend.activity.records.clone();
    runtime.next_baseline(poll).await;
    let polled = runtime.native_calls();
    let (job, result) = ask(&mut runtime).await;
    assert_eq!((job.key, result.event.status), (key.clone(), CollectionStatus::Complete));
    assert_eq!(runtime.native_calls()[2], polled[2] + 1);
    runtime.finish(result.outcome).await;
    assert!(matches!(runtime.scheduler.focused_state(&key).unwrap().status, FocusStatus::Completed { .. }));
}

/// The collector's own disk has no part in when a question may still start, so none is too slow for it.
#[tokio::test(start_paused = true)]
async fn a_question_is_asked_exactly_once_however_slow_the_disk_is() {
    for write in [100, 1_000, 2_000, 5_000].map(Duration::from_millis) {
        for from_archive in [false, true] {
            let archive = Archive::new().await;
            let fixture = Harness::with_recovery_store(1, from_archive.then_some(&archive.owner)).await;
            let mut runtime = Runtime::from_fixture(fixture).await;
            let recovery: Recovery<'_> = if from_archive { Some(&archive.store) } else { None };
            if from_archive {
                archive.take_over(&mut runtime).await;
            }
            slow::becomes(Disk { write, ..Disk::default() });
            let mut rounds = 1;
            while !runtime.try_enroll(recovery).await.unwrap() {
                rounds += 1;
                assert!(rounds < 6, "nobody can plan it with {write:?} for each write");
            }
            let (_, result) = ask_from(&mut runtime, recovery).await;
            slow::becomes(Disk::default());
            assert_eq!(result.event.status, CollectionStatus::Complete, "{write:?}, {from_archive}");
            assert_eq!(runtime.native_calls(), [2; 5], "one poll and one question: {write:?}, {from_archive}");
        }
    }
}

/// Before a question that nobody needs any more leaves the queue, its evidence is read again. Beside it is one that is
/// looked at quickly, because its answer isn't analyzed yet.
#[tokio::test(start_paused = true)]
async fn a_question_that_nobody_needs_leaves_the_queue_also_on_a_slow_disk() {
    let mut runtime = Runtime::from_fixture(Harness::new(2).await).await;
    assert!(runtime.enroll().await);
    let (asked, result) = ask(&mut runtime).await;
    runtime.finish(result.outcome).await;
    let other = runtime.scheduler.focused_keys().into_iter().find(|key| *key != asked.key).unwrap();
    let intent = runtime.fixture.journal.focused_intent(&other).await.unwrap().unwrap();
    let (status, issue) = (DiagnosticAnalysisStatus::Unresolved, DiagnosticAnalysisIssue::EvidenceUnavailable);
    let outbox = &mut runtime.fixture.outbox;
    set_analysis(outbox, intent.focus.parent(), &intent.episode_id, status, Some(issue)).await.unwrap();
    slow::becomes(Disk { piece: Duration::from_millis(1_500), write: Duration::ZERO });
    let mut rounds = 0;
    while runtime.scheduler.focused_state(&other).is_some() {
        assert!(rounds < 6, "it stays for good");
        runtime.reconcile().await;
        rounds += 1;
    }
    slow::becomes(Disk::default());
    assert!(rounds > 1, "one round was enough, so this proves nothing");
    assert_eq!(runtime.scheduler.focused_keys(), [asked.key]);
}
