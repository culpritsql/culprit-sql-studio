use super::*;
use crate::transaction_metadata::test_support::{empty_answer, observed_answer, waiting_key};
#[test]
fn a_history_count_requires_an_observed_row_bound_to_the_actual_followup() {
    let (mut answer, row) = empty_answer();
    let actor = waiting_key().session;
    assert!(answer.is_valid());
    assert_eq!(answer.observed_overflow_count(), None);
    answer.source_state = SourceState::Collected;
    answer.observation = Some(row);
    answer.request_end = Some(BlockingRequestState::SameStatement);
    assert_eq!(answer.observed_overflow_count(), Some(0));
    answer.overflowed_backends.push(actor);
    assert_eq!(answer.observed_overflow_count(), Some(1));
    answer.result.source_scope_id = answer.basis.source_scope_id.clone();
    assert_eq!(answer.observed_overflow_count(), None);
}

#[test]
fn the_answer_belongs_only_to_the_request_and_wait_mechanism_that_caused_the_read() {
    use culprit_model::NativeIdentity;
    use std::convert::Infallible;
    let proof = |key, mechanism| {
        PostgresPrerequisite::<RequestPoint<Infallible, Infallible>>::ObservedTransactionMetadataWait {
            key,
            statement_identity: NativeIdentity::new("statement"),
            mechanism,
        }
    };
    let answer = PostgresAnswer::from(observed_answer());
    let mechanism = TransactionMetadataWait::Subtransaction;
    assert!(answer.belongs_to(&proof(waiting_key(), mechanism)));
    assert!(!answer.belongs_to(&proof(waiting_key(), TransactionMetadataWait::MultiXact)));
    let mut next = waiting_key();
    next.request.as_mut().unwrap().generation = "2020-01-01T11:59:30Z".into();
    assert!(!answer.belongs_to(&proof(next, mechanism)));
}

#[test]
fn an_absent_original_requires_a_previously_observed_point_and_a_replayed_answer_must_match() {
    let observed = observed_answer();
    let (empty, _) = empty_answer();
    assert!(observed.verify_reopened(None).is_ok());
    assert!(empty.verify_reopened(None).is_err());
    assert!(empty.verify_reopened(Some(empty.clone())).is_ok());
    assert!(observed.verify_reopened(Some(observed.clone())).is_ok());
    let mut different = observed.clone();
    different.request_end = Some(BlockingRequestState::Changed);
    assert!(different.is_valid());
    assert!(observed.verify_reopened(Some(different)).is_err());
}
