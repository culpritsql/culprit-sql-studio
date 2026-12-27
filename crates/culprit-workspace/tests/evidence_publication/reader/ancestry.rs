use super::*;
use culprit_core::telemetry::publication::{PublishedRevision, published};
use culprit_protocol::{DiagnosticAncestryReference, DiagnosticAncestryRole, DiagnosticAncestryTarget};

/// What an incident rests on, for somebody who doesn't have its original.
fn assert_the_public_copy_names_the_same(revision: &DiagnosticRevision, links: &[DiagnosticAncestryReference<'_>]) {
    let copy = serde_json::to_vec(&published(revision).unwrap()).unwrap();
    let copy: PublishedRevision = serde_json::from_slice(&copy).unwrap();
    assert_eq!(copy, published(revision).unwrap(), "the row is read back by the type that wrote it");
    let named = |links: &[DiagnosticAncestryReference<'_>]| {
        links.iter().map(|link| format!("{link:?}")).collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(named(&copy.referenced_evidence().unwrap()), named(links));
}

#[test]
fn shared_canonical_history_uses_one_walk_for_temporary_answers_recovery_and_investigation_execution_owners() {
    let mut cases = crate::capture_fixtures::incident_history::IncidentHistoryCase::ALL
        .iter()
        .map(|case| crate::capture_fixtures::incident_history::incident_history_evidence(*case))
        .collect::<Vec<_>>();
    cases.push(crate::capture_fixtures::investigations::shared::shared_investigation_evidence());
    let mut answer = false;
    let mut result = false;
    let mut recovery = false;
    let mut shared_owner = false;
    for (_, records) in cases {
        for record in records {
            let TelemetryRecord::Operational(observation) = record else {
                continue;
            };
            let culprit_core::ObservationBody::DiagnosticRevision(revision) = observation.body else {
                continue;
            };
            assert!(revision.is_valid());
            let links = revision.referenced_evidence().unwrap();
            assert_the_public_copy_names_the_same(&revision, &links);
            for link in links {
                match link.target {
                    DiagnosticAncestryTarget::Record(reference) => assert!(reference.is_valid()),
                    DiagnosticAncestryTarget::Capture(capture) => assert!(capture.is_valid()),
                }
                answer |= link.role == DiagnosticAncestryRole::AnswerEvidence;
                result |= link.role == DiagnosticAncestryRole::SourceResult;
                recovery |= link.role == DiagnosticAncestryRole::Recovery;
                shared_owner |= link.role == DiagnosticAncestryRole::SharedExecutionOwner;
            }
        }
    }
    assert!(
        answer && result && recovery && shared_owner,
        "the shared typed corpus reaches all explicit ancestry channels"
    );
}
