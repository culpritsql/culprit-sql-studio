//! An update waits for a row that an idle session changed: from the rows of a scripted server to the published answer.
use super::*;
use culprit_core::read_adapter::bind_mysql_frozen;
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, reads::capture::recipes::DECLARED};
use culprit_mysql_provider::native_test_support::acquire_row_lock_fixture;
use culprit_protocol::{CollectionBudget, CollectionSubject, collector_fleet::ActivityPolicy};

/// The poll, what the question about its wait brought back, and the answer. With `gone`, nobody holds the row anymore.
async fn scenario(gone: bool, sequence: u64) -> (EvidenceCapture, EvidenceCapture, DiagnosticRevision) {
    let (polled, held) = acquire_row_lock_fixture(gone).await.unwrap();
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let polled = bind_mysql_frozen(FrozenCapture::Activity(polled), &request).unwrap();
    let basis = retained(polled.description, polled.records, sequence).await;
    let original = basis.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let TelemetryRecord::Activity(victim) = &original.records()[0].row().record else { panic!() };
    let episode = observe_diagnostic_activity(
        original.source(),
        original.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: victim }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T06:00:00.5Z",
    )
    .unwrap()
    .checkpoint
    .episodes
    .into_iter()
    .find(|episode| matches!(episode.signal, DiagnosticSignal::LockWait { .. }))
    .expect("the poll itself is enough for a case");
    let DiagnosticFocusPlan::Ready(focus) = episode.plan_focus(original.source(), victim, &reference).unwrap() else {
        panic!("the wait asks who holds the row")
    };
    let DiagnosticFocus::Blocking { focus, .. } = *focus else { panic!() };
    drop(original);
    request.selection = CollectionSelection::focused_blocking(focus);
    let declared = DECLARED.iter().find(|read| read.id == "mysql.blocking").unwrap();
    request.budget = declared.bounded(&CollectionBudget::default());
    let held = bind_mysql_frozen(FrozenCapture::Blocking(held), &request).unwrap();
    let captured = retained(held.description, held.records, sequence + 1).await;
    let answer = blocking_answer(&basis, &captured, episode, "2020-01-01T06:00:10Z");
    (basis, captured, answer)
}

#[tokio::test]
async fn the_answer_names_the_idle_session_that_changed_the_row() {
    let (basis, captured, answer) = scenario(false, 990_100).await;
    let history = history_revision(answer, 990_102).await;
    let diagnosis = project(&[&history, &basis, &captured], vec![]).unwrap();
    diagnosis.validate().unwrap();
    let [incident] = diagnosis.incidents.as_slice() else { panic!() };
    assert_eq!(incident.attribution_status, DerivedAttributionStatus::ActorOnly);
    let [affected] = incident.affected_queries.as_slice() else { panic!() };
    assert!(
        matches!(&affected.identity, Some(DerivedQueryIdentity::Activity { actor, .. }) if actor.session.id == "1")
    );
    let [culprit] = incident.culprit_queries.as_slice() else { panic!() };
    assert!(
        matches!(&culprit.identity, Some(DerivedQueryIdentity::NativeWaitOwner(owner)) if owner.session().unwrap().id == "2")
    );
    assert!(!culprit.sql.is_available(), "its last statement is context, not what locked the row");
    let holder = captured.records().iter().find_map(|row| match &row.row().record {
        TelemetryRecord::Activity(actor) if actor.key.session.id == "2" => Some(actor),
        _ => None,
    });
    assert_eq!(holder.unwrap().key.transaction.as_deref(), Some("420"));
    assert!(incident.mechanism.is_some());
    assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty());
    let published = serde_json::to_string(&diagnosis).unwrap();
    assert!(!published.contains("private"), "a value of the application's statement");
}

#[tokio::test]
async fn the_wait_stays_a_case_if_nobody_holds_the_row_anymore() {
    let (basis, captured, answer) = scenario(true, 990_200).await;
    let history = history_revision(answer, 990_202).await;
    let diagnosis = project(&[&history, &basis, &captured], vec![]).unwrap();
    let [incident] = diagnosis.incidents.as_slice() else { panic!() };
    assert!(incident.culprit_queries.is_empty() && incident.candidate_queries.is_empty());
    let [affected] = incident.affected_queries.as_slice() else { panic!() };
    assert!(
        matches!(&affected.identity, Some(DerivedQueryIdentity::Activity { actor, .. }) if actor.session.id == "1")
    );
    assert!(!incident.entry.reasons.is_empty());
}
