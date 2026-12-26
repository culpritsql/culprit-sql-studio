//! Which holder of query memory is blamed for a request that waits for it.
use super::*;
use crate::{
    request_work::memory::{ExecutionGrantResourceObservation, ExecutionGrantState, NativeExecutionGrant},
    test_support::{
        page_waits::reference,
        request_memory::{access, associated, context, observation},
    },
};
use culprit_model::{
    NativeIdentity,
    coverage::{CostliestPart, SourcePart},
};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_protocol::{
    NativeRecordIdentity,
    activity::ActivityWait,
    derived_diagnosis::participants::{DerivedParticipantStatement, DerivedStatementSupport, HeldUnit},
};

fn grant(session: &str, state: ExecutionGrantState) -> NativeExecutionGrant {
    let mut row: NativeExecutionGrant = observation(session, state);
    associated(&mut row);
    row.resource = Some(
        NativeIdentity::new("2")
            .qualified("resource_semaphore_id", "0")
            .qualified("kind", "sql-server-resource-governor"),
    );
    if state == ExecutionGrantState::Waiting {
        row.granted_kibibytes = None;
        row.used_kibibytes = None;
    }
    row
}

fn explain(affected: &NativeExecutionGrant, rows: &[NativeExecutionGrant]) -> IncidentExplanation {
    let receipt = |(row, ordinal): (&NativeExecutionGrant, u32)| {
        let key = NativeRecordIdentity::Operational { source: row.source.clone(), key: row.key().unwrap() };
        reference(key, ordinal)
    };
    let receipts = rows.iter().zip(0..).map(receipt).collect::<Vec<_>>();
    let recorded = receipts.iter().zip(rows).collect::<Vec<_>>();
    let coverage = StateSourceCoverage::observed(rows[0].source.clone(), rows.len() as u32, true);
    reservations(&affected.key().unwrap(), &context(), &coverage, true, &recorded, access()).unwrap()
}

fn sessions(incident: &IncidentExplanation, role: Role) -> Vec<&str> {
    let taking_part = incident.participants.entries.iter().filter(|entry| entry.is(role));
    taking_part.map(|entry| entry.actor.as_ref().unwrap().key().unwrap().session.id.as_str()).collect()
}

#[test]
fn only_the_session_whose_client_reads_slowly_keeps_the_memory_and_every_other_one_is_listed() {
    let waiter = grant("41", ExecutionGrantState::Waiting);
    let mut slow_client = grant("42", ExecutionGrantState::Granted);
    slow_client.request.as_mut().unwrap().wait = Some(ActivityWait {
        class: None,
        native_type: Some("ASYNC_NETWORK_IO".into()),
        elapsed_ms: Some(culprit_model::Counter::new(3000)),
        owners: vec![],
        identified_resources: vec![],
        resources: None,
    });
    let running = grant("43", ExecutionGrantState::Granted);
    let incident = explain(&waiter, &[waiter.clone(), slow_client, running]);
    assert_eq!(sessions(&incident, Role::Holder), ["42"]);
    assert_eq!(sessions(&incident, Role::Contributor), ["42", "43"]);
}

/// Of all that the semaphore gave out or could still give. A whole that is smaller than one of its parts was read at
/// another moment.
#[test]
fn a_holder_says_how_much_of_the_memory_the_server_reserved_for_it() {
    let waiter = grant("41", ExecutionGrantState::Waiting);
    let held = |granted: u64, whole: Option<(&str, u64)>| {
        let mut holder = grant("43", ExecutionGrantState::Granted);
        holder.granted_kibibytes = Some(Counter::new(granted));
        holder.resource_observation = whole.map(|(free, given)| ExecutionGrantResourceObservation {
            available_kibibytes: Some(free.into()),
            granted_kibibytes: Some(Counter::new(given)),
            grantee_count: None,
            waiter_count: None,
        });
        let incident = explain(&waiter, &[waiter.clone(), holder]);
        let [entry] = &incident.participants.entries[..] else { panic!("{incident:?}") };
        let held = entry.sightings[0].held.as_ref().unwrap().measured().unwrap().clone();
        assert_eq!(held.unit, HeldUnit::Bytes);
        (held.amount.get() / 1024, held.total.map(|total| total.get() / 1024))
    };
    assert_eq!(held(319_424, Some(("0", 1_069_704))), (319_424, Some(1_069_704)));
    assert_eq!(held(100, Some(("50", 100))), (100, Some(150)));
    assert_eq!(held(100, Some(("-20", 130))), (100, Some(110)));
    assert_eq!(held(100, Some(("0", 99))), (100, None));
    assert_eq!(held(100, None), (100, None));
}

/// The memory belongs to the request. Its current statement is a candidate only if the server gave the memory to it.
#[test]
fn a_statement_is_a_candidate_only_if_the_memory_was_reserved_for_it() {
    let waiter = grant("41", ExecutionGrantState::Waiting);
    for (relationship, is_candidate) in
        [(GrantStatementRelationship::ObservedCurrentStatement, true), (GrantStatementRelationship::Unresolved, false)]
    {
        let mut running = grant("43", ExecutionGrantState::Granted);
        running.statement_relationship = relationship;
        let incident = explain(&waiter, &[waiter.clone(), running]);
        let [entry] = &incident.participants.entries[..] else { panic!("{incident:?}") };
        let supported = |known: &DerivedParticipantStatement| match known {
            DerivedParticipantStatement::Supported { support, .. } => {
                matches!(&support[..], [only] if only.why == DerivedStatementSupport::HeldScarceResource)
            }
            _ => false,
        };
        assert!(entry.is(Role::Contributor) && !entry.statements.is_empty());
        assert_eq!(entry.statements.iter().any(supported), is_candidate, "{relationship:?}");
    }
}

#[test]
fn an_incident_says_first_how_many_requests_it_does_not_describe() {
    let waiter = grant("41", ExecutionGrantState::Waiting);
    let receipt = NativeRecordIdentity::Operational { source: waiter.source.clone(), key: waiter.key().unwrap() };
    let receipt = reference(receipt, 0);
    let said = |part| {
        let coverage = StateSourceCoverage::observed(waiter.source.clone(), 1, true).with_part(part);
        let rows = [(&receipt, &waiter)];
        let incident = reservations(&waiter.key().unwrap(), &context(), &coverage, true, &rows, access()).unwrap();
        incident.limitations[0].render()
    };
    let part = CostliestPart { read: 1, of: 300 };
    assert!(said(Some(SourcePart::Costliest(part))).starts_with("300 requests had query memory or waited for it"));
    assert!(said(Some(SourcePart::CostliestOfMore(part))).starts_with("At least 300 requests had query memory"));
    assert!(!said(None).contains("had query memory or waited"));
}
