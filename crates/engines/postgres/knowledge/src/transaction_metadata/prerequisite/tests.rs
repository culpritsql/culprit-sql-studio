use super::*;
use crate::transaction_metadata::test_support::{observed_answer, waiting_key};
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
