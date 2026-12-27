use super::*;
use crate::transaction_metadata::{
    TransactionMetadataWait,
    test_support::{empty_answer, observed_answer, waiting_key},
};
use culprit_model::NativeIdentity;

#[test]
fn a_later_answer_cannot_supply_a_missing_first_point_for_a_continuation() {
    let proof = PostgresPrerequisite::<()>::ObservedTransactionMetadataWait {
        key: waiting_key(),
        statement_identity: NativeIdentity::new("orders"),
        mechanism: TransactionMetadataWait::Subtransaction,
    };
    let empty = PostgresAnswer::from(empty_answer().0);
    let point = observed_answer();
    let observed = PostgresAnswer::from(point.clone());
    assert!(initial_observation(&[(&proof, &empty), (&proof, &observed)]).is_none());
    let (_, first) = initial_observation(&[(&proof, &observed), (&proof, &empty)]).unwrap();
    assert_eq!(first, &point);
}
