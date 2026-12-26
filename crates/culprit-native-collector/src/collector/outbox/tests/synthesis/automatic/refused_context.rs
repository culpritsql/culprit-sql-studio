//! One capture beside the judged one can't be used. Everything else of the analysis goes on without it.
use super::*;
use crate::capture_fixtures::commit_pipeline::{CommitPipelineCase, commit_pipeline_fixture};
use crate::collector::synthesis::RefusedCapture;
use culprit_model::{ErrorDetail, error_detail::CollectionStop};

fn actor() -> ActivityObservation {
    serde_json::from_value(serde_json::json!({
        "key": {
            "session": {"id": "61", "generation": "2020-01-01T07:00:00.1533333"},
            "request": {"id": "0", "generation": "request-1"},
        },
        "blocking_status": "known", "idle": false, "scope": "request-database", "state": "running",
        "open_transactions": 0, "elapsed_ms": "420000", "session_counters": {}, "request_counters": {},
        "statement": {"state": "unavailable", "reason": "not-collected"},
    }))
    .unwrap()
}

/// The file of a poll is damaged after its incident was found. The analysis says which capture is missing, and so does the
/// one that follows an interrupted try, although the queue has set the poll aside by then.
#[tokio::test]
async fn a_damaged_poll_costs_an_analysis_only_what_that_poll_would_have_said() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let whole = automatic(seen.clone(), None);
    install(&mut outbox, &whole).await;
    super::super::super::restored_diagnostics::earlier_poll(&mut outbox, actor(), SourcePartition::Target).await;
    let poll = super::super::super::eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", Some(actor())).await;
    assert!(turns(&outbox, &whole).await > 0);
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let update = super::super::super::restored_diagnostics::pending_update(&input, "damaged-poll");
    let diagnosis = outbox.commit_diagnostics(input, update).await.unwrap();

    let file = &poll.files.last().unwrap().file;
    let path = root.join("captures").join(&poll.capture.observation_id).join(file);
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b'x');
    fs::write(path, bytes).unwrap();
    let poll = original(&root, &poll);

    let owner = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let operation = owner.handle();
    let interrupted = automatic(seen.clone(), Some(Arc::new(Mutex::new(Some(owner)))));
    let error = outbox.delivery().synthesize_pending(&interrupted, operation, ()).await.unwrap_err();
    assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
    let SynthesisTurn::Committed { primary, refused_captures, .. } = turn(&outbox, &whole).await else { panic!() };
    assert_eq!(primary.capture, diagnosis);
    let [RefusedCapture { capture, .. }] = refused_captures.as_slice() else { panic!("{refused_captures:?}") };
    assert_eq!(*capture, poll);
    let seen = seen.lock().unwrap();
    let tries: Vec<_> = seen.iter().filter(|seen| seen.primary.capture == diagnosis).collect();
    let [first, second] = tries.as_slice() else { panic!("{tries:?}") };
    for tried in [first, second] {
        assert!(!tried.context.contains(&poll));
        assert_eq!(tried.refused, [(poll.clone(), Some(ErrorDetail::Outbox(OutboxProblem::Integrity)), false)]);
        assert!(tried.issues.contains(&SynthesisContextIssue::UnavailableOriginal { capture: poll.clone() }));
    }
}

/// The content is the one that the queue knows, and it isn't what the queue has chosen it for.
#[tokio::test]
async fn a_capture_that_is_not_what_the_queue_remembers_costs_only_itself() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut captures = Vec::new();
    for fixture in commit_pipeline_fixture(CommitPipelineCase::Exact).originals {
        captures.push(original(&root, &captured_fixture(&mut outbox, fixture.source, fixture.records).await));
    }
    let [judged, wrong, others @ ..] = captures.as_slice() else { panic!() };
    let id = wrong.capture.observation_id.clone();
    let change = "UPDATE synthesis_context_heads SET collected_from='2019-12-31T00:00:00Z' WHERE observation_id=?1";
    let changed = outbox.files.run(move || move |files| Ok(files.journal.test_conn().execute(change, [id]).unwrap()));
    assert_eq!(changed.await.unwrap(), 1);
    let SynthesisTurn::Committed { primary, refused_captures, .. } = turn(&outbox, &observer).await else { panic!() };
    assert_eq!(primary, *judged);
    assert_eq!(refused_captures.iter().map(|refused| &refused.capture).collect::<Vec<_>>(), [wrong]);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].refused, [(wrong.clone(), DeliveryProblem::Integrity.error().detail, true)]);
    assert!(others.iter().all(|other| seen[0].context.contains(other)), "the others stay");
    assert!(!seen[0].context.contains(wrong));
}
