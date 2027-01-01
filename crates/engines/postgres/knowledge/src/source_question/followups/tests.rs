use super::*;
use crate::{
    fixtures::writer_rows::orders,
    replication_errors::PostgresSubscriptionConflict as Conflict,
    subscription_writers::tests::counted,
    transaction_metadata::{
        TransactionMetadataWait,
        test_support::{context, empty_answer, observed_answer, waiting_key},
    },
};
use culprit_model::{MeasurementScope, NativeIdentity, SourceState};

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

/// Otherwise an incident takes the answer about another subscription, or about the same one another time.
#[test]
fn a_question_stays_with_the_subscription_and_the_incident_that_it_was_asked_for() {
    let row = NativeCounterSet {
        identity: NativeIdentity::new("orders").qualified("subid", "73"),
        scope: MeasurementScope::Server,
        properties: Default::default(),
        counters: vec![],
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let apply = PostgresReplicationError::Apply;
    assert_eq!(StoppedSubscription::id_in(apply.native_source(), &row), Some("73"));
    assert_eq!(StoppedSubscription::id_in("pg_stat_archiver", &row), None);

    let (asked, own) = (orders(), context("2026-11-15T09:59:00Z").target);
    let mut elsewhere = own.clone();
    let CollectionTarget::Database(database) = &mut elsewhere else { panic!("a database") };
    database.database = "archive".into();
    assert!(asked.is_the_one(Some("73"), &own, &own));
    for (id, read_in) in [(Some("74"), &own), (None, &own), (Some("73"), &elsewhere)] {
        assert!(!asked.is_the_one(id, read_in, &own), "{id:?}");
    }

    let errors = counted(apply, &[(Conflict::InsertExists, 3)]);
    let first = &errors.after.reference;
    assert!(asked.opens(Some(&errors), first, first));
    assert!(!asked.opens(Some(&errors), &errors.before.reference, first), "another row");
    let other_conflicts = counted(apply, &[(Conflict::UpdateExists, 3)]);
    for errors in [Some(&other_conflicts), None] {
        assert!(!asked.opens(errors, first, first));
    }
}
