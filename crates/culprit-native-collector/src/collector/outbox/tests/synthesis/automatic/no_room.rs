//! The captures before one took all the room of an analysis. Nothing is known to be wrong with that one, so the answer says
//! that it is there, and not that it is damaged or that nobody has read it.
use super::{
    answers::{SeenIncidents, open_incident, real_analysis},
    machines::{nodes, request_waits},
    statement_incidents::diagnose,
    *,
};
use culprit_checks::case::CasePart;
use culprit_model::ErrorDetail;

/// From now on, this capture alone needs everything that an analysis may read.
async fn leave_no_room_for(outbox: &Outbox, capture: &CollectionManifest) {
    let bytes = CompletedCaptureBudget::default().max_bytes;
    let grow = format!("UPDATE captures SET charged_bytes={bytes} WHERE observation_id=?1");
    let id = capture.capture.observation_id.clone();
    let grown = outbox.files.run(move || move |files| Ok(files.journal.test_conn().execute(&grow, [id]).unwrap()));
    assert_eq!(grown.await.unwrap(), 1);
}

/// Analyzes everything with the rules of the product. No analysis reports a capture that somebody would have to look after.
async fn only_incident(outbox: &Outbox, seen: &SeenIncidents) -> DerivedIncident {
    let analysis = real_analysis(seen);
    loop {
        match turn(outbox, &analysis).await {
            SynthesisTurn::Committed { refused_captures, .. } => assert_eq!(refused_captures, []),
            SynthesisTurn::Idle => break,
            other => panic!("{other:?}"),
        }
    }
    let seen = seen.lock().unwrap();
    let [(incidents, ..)] = seen.as_slice() else { panic!("{} analyses with an incident", seen.len()) };
    let [incident] = incidents.as_slice() else { panic!("{} incidents", incidents.len()) };
    incident.clone()
}

/// What an answer says if it had no room for the capture that this part rests on.
fn had_no_room(part: CasePart<'_>) -> String {
    let said = part.missing(&OutboxProblem::NoRoom.error()).render();
    assert!(said.contains("What was saved is there, but this analysis had no room for it."), "{said}");
    said
}

fn says(incident: &DerivedIncident, sentence: &str) -> bool {
    incident.entry.reasons.iter().any(|reason| reason.as_str() == sentence)
}

#[tokio::test]
async fn an_incident_names_the_read_of_the_nodes_for_which_its_analysis_had_no_room() {
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let seen = SeenIncidents::default();
    install(&mut outbox, &real_analysis(&seen)).await;
    let closest = nodes(&mut outbox, "11:59", true).await;
    request_waits(&mut outbox, false).await;
    for _ in 0..2 {
        diagnose(&mut outbox).await;
    }
    leave_no_room_for(&outbox, &closest).await;
    let incident = only_incident(&outbox, &seen).await;
    let missing = had_no_room(CasePart::Machines { read_at: "2020-01-01T11:59:01Z" });
    assert!(says(&incident, &missing), "{:?}", incident.entry.reasons);
    assert_eq!(incident.case.machines, None, "it doesn't say that the collector has no such read");
}

#[tokio::test]
async fn an_incident_says_that_there_was_no_room_for_its_first_poll_and_not_that_the_poll_is_damaged() {
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let seen = SeenIncidents::default();
    install(&mut outbox, &real_analysis(&seen)).await;
    let first = open_incident(&mut outbox).await;
    leave_no_room_for(&outbox, &first).await;
    let incident = only_incident(&outbox, &seen).await;
    assert!(says(&incident, &had_no_room(CasePart::Opening)), "{:?}", incident.entry.reasons);
}

/// The analysis names the capture once, whoever asked for it, and an interrupted try that is made again says the same.
#[tokio::test]
async fn an_analysis_names_each_capture_that_it_had_no_room_for_and_says_the_same_after_an_interruption() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let whole = automatic(seen.clone(), None);
    install(&mut outbox, &whole).await;
    let closest = nodes(&mut outbox, "11:59", true).await;
    let opened = request_waits(&mut outbox, false).await;
    diagnose(&mut outbox).await;
    assert!(turns(&outbox, &whole).await > 0);
    diagnose(&mut outbox).await;
    leave_no_room_for(&outbox, &closest).await;

    let owner = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let operation = owner.handle();
    let interrupted = automatic(seen.clone(), Some(Arc::new(Mutex::new(Some(owner)))));
    outbox.delivery().synthesize_pending(&interrupted, operation, ()).await.unwrap_err();
    let SynthesisTurn::Committed { primary, refused_captures, .. } = turn(&outbox, &whole).await else { panic!() };
    assert_eq!(refused_captures, []);

    let (opened, closest) = (original(&root, &opened), original(&root, &closest));
    let seen = seen.lock().unwrap();
    let tries: Vec<_> = seen.iter().filter(|seen| seen.primary == primary).collect();
    assert_eq!(tries.len(), 2);
    let read = ReadInterval { from: "2020-01-01T11:59:00Z".into(), until: "2020-01-01T11:59:01Z".into() };
    for tried in tries {
        assert_eq!(tried.context, std::slice::from_ref(&opened));
        assert_eq!(tried.refused, [(closest.clone(), Some(ErrorDetail::Outbox(OutboxProblem::NoRoom)), false)]);
        assert_eq!(tried.refused_machines, [(closest.clone(), read.clone())]);
        let named = SynthesisContextIssue::NoRoom { capture: closest.clone() };
        assert_eq!(tried.issues.iter().filter(|issue| **issue == named).count(), 1);
        assert!(!tried.issues.iter().any(|issue| matches!(issue, SynthesisContextIssue::UnavailableOriginal { .. })));
    }
}
