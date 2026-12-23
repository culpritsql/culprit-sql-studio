//! A sample that can't be diagnosed ends with the rule that it broke. Whatever comes after it is diagnosed.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending, save},
    outbox::Outbox,
};
use culprit_collector::diagnostics::DiagnosticTurn;
use culprit_core::collector_diagnostics::Diagnosis;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{DiagnosisRefusal, MAX_DIAGNOSTIC_EPISODES};
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn a_sample_that_breaks_a_rule_changes_no_incident_and_the_next_one_is_diagnosed() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    for second in [0, 2, 4, 6] {
        baseline(&mut files, vec![activity("42")], true, second);
    }
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let (policies, cancellation) = (
        DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap(),
        CancellationToken::new(),
    );
    assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 1, None).await.unwrap(), 1);
    let incidents = async |outbox: &Outbox| {
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
        page.checkpoints.into_iter().next().unwrap().episodes
    };
    let open = incidents(&outbox).await;
    assert!(!open.is_empty());

    let content = Box::new(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap());
    let broken = locate_error!(CollectionStop::InvalidPage.error(), "diagnostic.history.groups");
    assert!(matches!(save(&mut outbox, content, Err(broken)).await.unwrap(), DiagnosticTurn::Committed));

    let large = Box::new(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap());
    let ongoing = (1..MAX_DIAGNOSTIC_EPISODES as i64).map(|index| {
        let mut incident = uncertain::before_the_restart(&open[0], index);
        incident.lifecycle = DiagnosticLifecycle::Active;
        incident
    });
    let too_much = update(&large, ongoing.collect(), "too much");
    assert!(matches!(
        save(&mut outbox, large, Ok(Diagnosis::from(too_much))).await.unwrap(),
        DiagnosticTurn::Committed
    ));

    assert_eq!(incidents(&outbox).await, open);
    let refused = ["diagnostic.commit.size", "diagnostic.history.groups"]
        .map(|rule| (("fixture".to_owned(), DiagnosisRefusal::Content { rule: Some(rule.into()) }), 1));
    assert_eq!(outbox.delivery().refused_diagnoses(), BTreeMap::from(refused));

    assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 9, None).await.unwrap(), 1);
    let later = incidents(&outbox).await;
    assert_eq!(later.len(), open.len());
    assert!(later.iter().zip(&open).all(|(later, open)| later.id == open.id && later.last_seen_at > open.last_seen_at));
}
