use super::*;
use crate::transaction_metadata::{
    TransactionMetadataWait,
    test_support::{observed_answer, waiting_key},
};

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
