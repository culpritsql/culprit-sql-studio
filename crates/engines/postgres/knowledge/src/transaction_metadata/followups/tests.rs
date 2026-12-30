use super::*;
use crate::transaction_metadata::{
    TransactionMetadataWait,
    test_support::{empty_answer, observed_answer, waiting_key},
};
use culprit_model::{NativeIdentity, SourceState};

fn proof() -> PostgresPrerequisite<()> {
    PostgresPrerequisite::ObservedTransactionMetadataWait {
        key: waiting_key(),
        statement_identity: NativeIdentity::new("orders"),
        mechanism: TransactionMetadataWait::Subtransaction,
    }
}

#[test]
fn only_an_answer_that_found_the_request_gone_came_too_late() {
    let is_late = |answer| came_too_late(&[(&proof(), &PostgresAnswer::from(answer))]);
    let gone = empty_answer().0;
    assert!(is_late(gone.clone()));
    assert!(!is_late(TransactionMetadataAnswer { source_state: SourceState::Unavailable, ..gone }));
    assert!(!is_late(observed_answer()));
    assert!(!came_too_late::<()>(&[]), "nobody has asked yet");
}

#[test]
fn a_later_answer_cannot_supply_a_missing_first_point_for_a_continuation() {
    let proof = proof();
    let empty = PostgresAnswer::from(empty_answer().0);
    let point = observed_answer();
    let observed = PostgresAnswer::from(point.clone());
    assert!(initial_observation(&[(&proof, &empty), (&proof, &observed)]).is_none());
    let (_, first) = initial_observation(&[(&proof, &observed), (&proof, &empty)]).unwrap();
    assert_eq!(first, &point);
}
