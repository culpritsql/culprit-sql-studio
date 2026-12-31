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
