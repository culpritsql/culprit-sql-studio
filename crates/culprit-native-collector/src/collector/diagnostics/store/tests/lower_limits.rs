//! An operator may lower the limits of a queue, but not so far that its samples wait for their diagnoses for good.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_model::error_detail::OutboxProblem;
use culprit_protocol::collector_fleet::ActivityPolicy;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn limits_without_room_for_the_waiting_diagnoses_are_refused_and_the_least_that_is_named_is_enough() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    for minutes in 0..6 {
        baseline(&mut files, vec![activity("42")], true, minutes);
    }
    drop(files);
    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    let held = outbox.status(1, None).await.unwrap();
    assert_eq!(held.captures, 6);

    let usual = OutboxLimits::default();
    let few_bytes = OutboxLimits { max_bytes: held.charged_bytes + (1 << 20), ..usual.clone() };
    for lower in [OutboxLimits { max_captures: 6, ..usual.clone() }, few_bytes] {
        let refused = outbox.set_limits(&lower).await.unwrap_err();
        assert_eq!(refused.detail, Some(ErrorDetail::Outbox(OutboxProblem::InvalidLimits)), "{lower:?}");
        assert_eq!(
            refused.diagnostic().unwrap().locator_in_test(),
            Some("outbox.limits.finish_the_queue"),
            "{lower:?}"
        );
    }
    outbox.set_limits(&OutboxLimits { max_captures: 7, ..usual }).await.unwrap();
    let policies = DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
    let one = analyze_pending(&mut outbox, &policies.unwrap(), &CancellationToken::new(), 1, None).await;
    assert_eq!(one.unwrap(), 1);
}
