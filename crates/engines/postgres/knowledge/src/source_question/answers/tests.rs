use super::*;
use crate::transaction_metadata::{
    TransactionMetadataWait,
    test_support::{observed_answer, waiting_key},
};
use crate::{
    fixtures::writer_rows::{asked, orders},
    subscription_writers::tests::answer as answer_about,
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

#[test]
fn an_answer_about_a_subscription_belongs_only_to_the_conflicts_that_were_asked_about() {
    use std::convert::Infallible;
    let proof =
        |subscription| PostgresPrerequisite::<RequestPoint<Infallible, Infallible>>::ObservedStoppedSubscription {
            subscription: Box::new(subscription),
        };
    let answer = PostgresAnswer::from(answer_about(&[asked(Some("orders"))]));
    assert!(answer.belongs_to(&proof(orders())));
    let mut later = orders();
    later.counted_at = "2026-11-15T09:59:30Z".into();
    assert!(!answer.belongs_to(&proof(later)));
    assert!(!PostgresAnswer::from(observed_answer()).belongs_to(&proof(orders())));
}
