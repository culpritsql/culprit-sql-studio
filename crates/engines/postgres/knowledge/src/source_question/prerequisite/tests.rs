use super::*;
use crate::replication_errors::PostgresReplicationError;
use crate::transaction_metadata::test_support::{
    observed_answer, receipt,
    request::{Point, continuation},
    waiting_key,
};
use culprit_model::{
    DatabaseIdentity, EngineId, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    coverage::StateSourceCoverage, plan::digest,
};
use culprit_protocol::{DatasetFields, SourcePartition, StateSnapshotDescription, own_rows::test_support::SavedRead};
use std::convert::Infallible;

type Proof = PostgresPrerequisite<RequestPoint<Infallible, Infallible>>;

fn wait(key: ActivityKey, statement: &str) -> PostgresDiagnosticSignal {
    PostgresDiagnosticSignal::TransactionMetadataWait {
        key,
        statement_identity: Some(NativeIdentity::new(statement)),
        mechanism: TransactionMetadataWait::Subtransaction,
    }
}

#[test]
fn the_proof_requires_an_identified_session_request_and_statement_on_the_same_basis() {
    let answer = observed_answer();
    let target = &answer.basis_context.target;
    let proof = Proof::from_signal(&wait(waiting_key(), "orders")).unwrap();
    assert!(proof.justifies_basis(&answer.basis, target));

    let mut another = answer.basis.clone();
    let mut other_request = waiting_key();
    other_request.request.as_mut().unwrap().id = "another".into();
    another.native_key = NativeRecordIdentity::Activity(other_request);
    assert!(!proof.justifies_basis(&another, target));

    let unidentified = Proof::from_signal(&wait(waiting_key(), "")).unwrap();
    assert!(!unidentified.justifies_basis(&answer.basis, target));
    let mut missing_request = waiting_key();
    missing_request.request = None;
    let mut invalid_login = waiting_key();
    invalid_login.session.id.clear();
    for participant in [missing_request, invalid_login] {
        assert!(!Proof::from_signal(&wait(participant, "orders")).unwrap().is_complete());
    }
}

#[test]
fn an_incident_needs_both_its_own_first_receipt_and_an_unanswered_wait_for_the_same_statement() {
    let answer = observed_answer();
    let first = &answer.basis;
    let waiting = wait(waiting_key(), "orders");
    let other = wait(waiting_key(), "invoices");
    let proof = Proof::from_signal(&waiting).unwrap();
    let admits =
        |basis, signal| proof.fits_incident(basis, first, signal, |_| panic!("the initial read has no continuation"));
    assert!(admits(first, Some(&waiting)));
    assert!(!admits(first, None));
    assert!(!admits(first, Some(&other)));
    assert!(!admits(answer.observation.as_ref().unwrap(), Some(&waiting)));
}

/// The request that a later poll shows. It waits for the record of subtransactions.
fn later_request() -> Point {
    continuation(digest(b"first point")).request.original
}

fn waits_for(mechanism: TransactionMetadataWait) -> PostgresDiagnosticSignal {
    PostgresDiagnosticSignal::TransactionMetadataWait {
        key: waiting_key(),
        statement_identity: Some(NativeIdentity::new("orders")),
        mechanism,
    }
}

/// Otherwise the answer about a request that waits for something else is shown as the cause of the incident.
#[test]
fn the_next_request_stands_in_for_the_first_only_if_it_waits_for_the_same() {
    let request = later_request();
    let subtransaction = waits_for(TransactionMetadataWait::Subtransaction);
    let multixact = waits_for(TransactionMetadataWait::MultiXact);
    let next = PostgresPrerequisite::next_after(&subtransaction, &request).unwrap();
    assert_eq!(next.participant().unwrap().0, &request.key);
    assert!(next.matches_signal(&subtransaction));
    assert!(!next.matches_signal(&multixact));
    assert!(PostgresPrerequisite::next_after(&multixact, &request).is_none());
}

/// The poll that the row comes from. Only its target counts here.
fn poll(target: CollectionTarget) -> SavedRead<crate::source_question::PostgresDataset> {
    let at = || "2026-11-15T10:01:00.000003Z".to_owned();
    SavedRead {
        target,
        partition: SourcePartition::Target,
        source: "postgres-activity".into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: at(),
            observed_until: at(),
            records: 1,
            sources: vec![StateSourceCoverage::collected("postgres-activity".into(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    }
}

/// Otherwise the answer is shown beside a request that nobody asked about.
#[test]
fn a_question_starts_only_from_the_row_with_the_request_the_statement_and_the_wait_that_it_names() {
    let request = later_request();
    let source = poll(observed_answer().basis_context.target);
    let basis = receipt("later", NativeRecordIdentity::Activity(request.key.clone()));
    let signal = PostgresDiagnosticSignal::request(&request).unwrap();
    let proof = PostgresPrerequisite::from_signal(&signal).unwrap();
    let starts = |request: &Point, basis: &DiagnosticEvidenceRef| proof.matches_activity(&source, request, basis);
    assert!(starts(&request, &basis));

    let elsewhere = receipt("later", NativeRecordIdentity::Activity(waiting_key()));
    assert!(!starts(&request, &elsewhere), "the row of another request");
    let another = |change: fn(&mut Point)| {
        let mut request = later_request();
        change(&mut request);
        request
    };
    for (what, request) in [
        ("request", another(|request| request.key = waiting_key())),
        ("statement", another(|request| request.statement_identity = Some(NativeIdentity::new("invoices")))),
        ("wait", another(|request| request.wait = None)),
    ] {
        assert!(!starts(&request, &basis), "another {what}");
    }

    // The number of a session without a start can belong to another one by now.
    let nameless = another(|request| request.key.session.generation = "unknown".into());
    let (key, statement_identity) = (nameless.key.clone(), nameless.statement_identity.clone().unwrap());
    let basis = receipt("later", NativeRecordIdentity::Activity(key.clone()));
    let mechanism = signal.mechanism();
    let proof = PostgresPrerequisite::ObservedTransactionMetadataWait { key, statement_identity, mechanism };
    assert!(!proof.matches_activity(&source, &nameless, &basis));
}

/// Otherwise an incident takes the answer that belongs to another moment, or to another incident.
#[test]
fn each_kind_of_question_belongs_to_its_own_poll_of_the_incident() {
    let answer = observed_answer();
    let first = &answer.basis;
    let request = later_request();
    let later = receipt("later", NativeRecordIdentity::Activity(request.key.clone()));

    let next = PostgresPrerequisite::next_after(&wait(waiting_key(), "orders"), &request).unwrap();
    assert!(next.matches_episode_basis(&later, first, |_| false));
    assert!(!next.matches_episode_basis(first, first, |_| true), "the first poll showed the first request");

    let again = continuation(digest(b"first point"));
    let parent = again.request.parent.clone();
    let again = PostgresPrerequisite::ObservedTransactionMetadataContinuation { continuation: Box::new(again) };
    assert!(again.matches_episode_basis(&parent, first, |_| true));
    assert!(!again.matches_episode_basis(&parent, first, |_| false), "the poll shows another request");
    assert!(!again.matches_episode_basis(first, first, |_| true), "another poll");
}

#[test]
fn a_continuation_starts_only_from_the_row_of_its_own_request() {
    let again = continuation(digest(b"first point"));
    let (parent, target) = (again.request.parent.clone(), again.request.target.clone());
    let again = PostgresPrerequisite::ObservedTransactionMetadataContinuation { continuation: Box::new(again) };
    assert!(again.accepts_basis(&parent, &target));
    let same_request_in_another_poll = receipt("another", parent.native_key.clone());
    assert!(!again.accepts_basis(&same_request_in_another_poll, &target));
    let CollectionTarget::Database(mut elsewhere) = target else { panic!("a database") };
    elsewhere.database = "archive".into();
    assert!(!again.accepts_basis(&parent, &elsewhere.into()));
}

#[test]
fn only_the_error_counters_of_a_database_lead_to_the_question_about_a_subscription() {
    let subscription = Box::new(crate::subscription_writers::tests::orders());
    let proof = Proof::ObservedStoppedSubscription { subscription };
    let own = observed_answer().basis_context.target;
    let source = PostgresReplicationError::Apply.native_source().into();
    let counters = receipt("look", NativeRecordIdentity::Operational { source, key: "orders".into() });
    assert!(proof.accepts_basis(&counters, &own));
    assert!(!proof.accepts_basis(&observed_answer().basis, &own), "the row of a session");
    let CollectionTarget::Database(database) = &own else { panic!("a database") };
    let of_another_engine = DatabaseIdentity { engine: EngineId::from_static("another"), ..database.clone() };
    assert!(!proof.accepts_basis(&counters, &of_another_engine.into()));
    let server = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("system"),
        native: NativeIdentity::new("server"),
    };
    assert!(!proof.accepts_basis(&counters, &CollectionTarget::Shared(server)));
}
