use super::*;
use crate::transaction_metadata::test_support::{observed_answer, request::continuation};
use culprit_model::plan::digest;

#[test]
fn the_first_answer_is_not_a_counter_followup_and_a_pending_one_cannot_borrow_ambient_history() {
    let continuation = continuation(digest(b"first point"));
    let first = PostgresPrerequisite::ObservedTransactionMetadataWait {
        key: continuation.request.original.key.clone(),
        statement_identity: continuation.request.statement_identity.clone().unwrap(),
        mechanism: continuation.mechanism,
    };
    let next = PostgresPrerequisite::ObservedTransactionMetadataContinuation { continuation: Box::new(continuation) };
    assert_eq!(first.starting_point(), StartsFrom::First);
    assert_eq!(next.starting_point(), StartsFrom::Continuation);
    let answer = observed_answer();
    let observation = answer.observation.as_ref().unwrap();
    let recorded = PostgresAnswer::from(answer.clone());
    let initial = CounterFollowup::among(&[(&first, Some(&recorded))]);
    assert!(matches!(initial, CounterFollowup::Unplanned));
    let pending = CounterFollowup::among(&[(&first, Some(&recorded)), (&next, None)]);
    assert!(!pending.selects(&answer, observation));
    let completed = CounterFollowup::among(&[(&first, Some(&recorded)), (&next, Some(&recorded))]);
    assert!(matches!(completed, CounterFollowup::Recorded(replay) if *replay == answer));
}
