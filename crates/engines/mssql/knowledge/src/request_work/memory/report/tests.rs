//! What the report of query memory says, and what it withholds.
use crate::{
    request_work::memory::{
        ExecutionGrantQueue, ExecutionGrantState, NativeExecutionGrant, RequestGrantAssociation,
        report::RequestMemoryEvidence,
    },
    test_support::request_memory::{access, associated, context, coverage, observation},
};
use culprit_model::{
    Counter, NativeIdentity, Result, SourceOutcome, SourceState,
    plan::{DefinitionPayload, PayloadUnavailable},
    reports::memory_participants::MemoryParticipantsReport,
    t,
};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_protocol::SourcePartition;
mod admission;
mod maintenance;
mod output_wait;
mod participants;
mod reservation_demand;
mod workload_group_tempdb;

fn explain_read(rows: &[&NativeExecutionGrant], source: Option<&SourceOutcome>) -> Result<MemoryParticipantsReport> {
    RequestMemoryEvidence { context: &context(), observations: rows }.explain_in(source, access())
}

#[test]
fn waiting_and_reserved_participants_keep_exact_native_values_without_a_waste_or_owner_verdict() {
    let mut waiter = observation("waiter", ExecutionGrantState::Waiting);
    waiter.granted_kibibytes = None;
    waiter.used_kibibytes = None;
    waiter.wait_ms = Some(Counter::new(9_007_199_254_740_993));
    associated(&mut waiter);
    let holder = observation("holder", ExecutionGrantState::Granted);
    let report = explain_read(&[&holder, &waiter], Some(&coverage(SourceState::Partial))).unwrap();
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.entries[0].observation_key, waiter.key().unwrap());
    assert_eq!(report.entries[0].observation_identity, waiter.identity);
    assert_eq!(report.entries[1].observation_key, holder.key().unwrap());
    assert!(report.entries[0].title.contains("9007199254740993"));
    assert!(report.entries[0].explanation.contains("9007199254740993 ms"));
    assert!(report.entries[1].explanation.contains("0 KiB"));
    assert!(report.entries[1].explanation.contains(&t!("view.request_memory.granted.explanation")));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.request_memory.limit.unowned")));
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("SELECT payload"), "the explanation references one original native row");
    assert!(!json.contains("9264"));
    for entry in &report.entries {
        assert!(!entry.investigation.is_empty() && !entry.verify.is_empty());
    }
}

#[test]
fn missing_changed_and_unqualified_requests_remain_distinct_from_observed_current_sql() {
    for (association, message) in [
        (RequestGrantAssociation::MissingRequest, "view.request_memory.request.missing"),
        (RequestGrantAssociation::ChangedRequest, "view.request_memory.request.changed"),
        (RequestGrantAssociation::InsufficientEvidence, "view.request_memory.request.unqualified"),
    ] {
        let mut row = observation("unowned", ExecutionGrantState::Granted);
        row.request_association = association;
        let report = explain_read(&[&row], None).unwrap();
        assert!(report.entries[0].explanation.contains(&culprit_model::i18n::t(message, &[])));
        assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.request_memory.limit.unowned")));
        assert_eq!(row.scope, None);
    }
    let mut row = observation("observed", ExecutionGrantState::Granted);
    associated(&mut row);
    let report = explain_read(&[&row], None).unwrap();
    assert!(report.entries[0].explanation.contains(&t!("view.request_memory.request.observed_statement")));
    assert!(!report.limitations.iter().any(|text| text.as_str() == t!("view.request_memory.limit.unowned")));
    row.statement_relationship = GrantStatementRelationship::Unresolved;
    row.request.as_mut().unwrap().statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    let report = explain_read(&[&row], None).unwrap();
    assert!(report.entries[0].explanation.contains(&t!("view.request_memory.request.statement_unavailable")));
}

#[test]
fn empty_partial_unavailable_and_unknown_source_do_not_claim_healthy_history() {
    for state in [SourceState::Empty, SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable] {
        let source = coverage(state);
        let report = explain_read(&[], Some(&source)).unwrap();
        assert_eq!(report.source_state, Some(state));
        assert!(report.entries.is_empty());
        assert_eq!(report.summary, t!("view.request_memory.summary.empty"));
        assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.request_memory.limit.observation")));
    }
    let report = explain_read(&[], None).unwrap();
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.memory_participants.limit.source_unknown")));
}

#[test]
fn conflicting_sources_duplicate_grants_and_invalid_native_values_are_rejected() {
    let row = observation("same-native-grant", ExecutionGrantState::Granted);
    let mut changed = row.clone();
    changed.used_kibibytes = Some(Counter::new(512));
    assert!(explain_read(&[&row, &changed], None).is_err(), "mutable counters cannot invent a second grant identity");
    let mut foreign = row.clone();
    foreign.source = "another native source".into();
    assert!(explain_read(&[&row, &foreign], None).is_err());
    assert!(explain_read(&[&row], Some(&coverage(SourceState::Empty))).is_err());
    assert!(explain_read(&[], Some(&coverage(SourceState::Collected))).is_err());
    let mut source = coverage(SourceState::Collected);
    source.source = culprit_model::SourceId::parse("wrong source").expect("valid fixture identifier");
    assert!(explain_read(&[&row], Some(&source)).is_err());
}

#[test]
fn native_grant_order_is_deterministic_and_peak_memory_never_becomes_current_usage() {
    let first = observation("first", ExecutionGrantState::Granted);
    let mut second = observation("second", ExecutionGrantState::Granted);
    second.requested_kibibytes = Some(Counter::new(2048));
    second.maximum_used_kibibytes = Some(Counter::new(9_007_199_254_740_993));
    second.used_kibibytes = None;
    let forward = explain_read(&[&first, &second], None).unwrap();
    let reverse = explain_read(&[&second, &first], None).unwrap();
    assert_eq!(forward, reverse);
    let entry = forward.entries.iter().find(|entry| entry.observation_key == second.key().unwrap()).unwrap();
    assert!(!entry.explanation.contains(&t!("view.request_memory.metric.used", n = "0")));
    assert!(!entry.explanation.contains("9007199254740993"));
}

#[test]
fn verified_resources_retain_one_exact_roster_without_turning_reservations_into_blockers_or_capacity() {
    let resource = NativeIdentity::new("native-pool").qualified("semaphore", "0");
    let mut waiter = observation("waiter", ExecutionGrantState::Waiting);
    associated(&mut waiter);
    waiter.resource = Some(resource.clone());
    waiter.queue = ExecutionGrantQueue {
        identity: Some(NativeIdentity::new("queue-1")),
        position: Some(Counter::new(9_007_199_254_740_993)),
        next_candidate: Some(false),
        small: Some(true),
    };
    let mut reservation = observation("reservation", ExecutionGrantState::Granted);
    associated(&mut reservation);
    reservation.resource = Some(resource.clone());
    reservation.queue.identity = Some(NativeIdentity::new("different-queue"));
    reservation.maximum_used_kibibytes = Some(Counter::new(u64::MAX));
    let mut other = observation("another-semaphore", ExecutionGrantState::Granted);
    associated(&mut other);
    other.resource = Some(resource.qualified("semaphore", "1"));
    let mut unverified = observation("unknown-request", ExecutionGrantState::Granted);
    unverified.resource = waiter.resource.clone();
    let explained =
        explain_read(&[&reservation, &unverified, &other, &waiter], Some(&coverage(SourceState::Partial))).unwrap();
    let group =
        explained.admission_resources.iter().find(|group| Some(&group.resource) == waiter.resource.as_ref()).unwrap();
    assert_eq!(group.participants.len(), 2);
    assert!(group.participants.iter().any(|row| row.observation_identity == waiter.identity));
    assert!(group.participants.iter().any(|row| row.observation_identity == reservation.identity));
    let subject = explained.entries.iter().find(|entry| entry.observation_identity == waiter.identity).unwrap();
    assert_eq!(subject.grant_admission, waiter.resource);
    assert!(subject.explanation.contains("9007199254740993"));
    assert!(subject.explanation.contains(&t!("view.request_memory.queue.not_next")));
    assert!(subject.explanation.contains(&t!("view.request_memory.queue.small")));
    assert!(
        explained
            .entries
            .iter()
            .find(|entry| entry.observation_identity == unverified.identity)
            .unwrap()
            .grant_admission
            .is_none()
    );
    assert!(explained.limitations.iter().any(|text| text.as_str() == t!("view.request_memory.limit.population")));
    assert!(!serde_json::to_string(&explained).unwrap().contains("18446744073709551615"));
}

#[test]
fn missing_owner_resource_or_request_proof_keeps_native_positives_but_cannot_link_participants() {
    for missing in ["member", "epoch", "resource", "statement"] {
        let mut native = context();
        let mut row: NativeExecutionGrant = observation("waiter", ExecutionGrantState::Waiting);
        associated(&mut row);
        row.resource = Some(NativeIdentity::new("resource"));
        match missing {
            "member" => native.partition = SourcePartition::InstanceLocal { member: None, epoch: Some("epoch".into()) },
            "epoch" => native.partition = SourcePartition::InstanceLocal { member: None, epoch: None },
            "resource" => row.resource = None,
            "statement" => row.request.as_mut().unwrap().statement_identity = None,
            _ => unreachable!(),
        }
        let rows = [&row];
        let explained =
            RequestMemoryEvidence { context: &native, observations: &rows }.explain_in(None, access()).unwrap();
        assert!(explained.admission_resources.is_empty(), "{missing}");
        assert!(explained.entries[0].grant_admission.is_none());
        assert!(explained.entries[0].title.contains("9007199254740993"));
        assert!(explained.entries[0].explanation.contains(&t!("view.request_memory.queue.unknown")));
    }
}

#[test]
fn admission_context_rejects_cross_database_cross_point_or_nonlocal_reads() {
    let mut row: NativeExecutionGrant = observation("waiter", ExecutionGrantState::Waiting);
    associated(&mut row);
    for mutation in ["database", "point", "partition"] {
        let mut native = context();
        let mut changed = row.clone();
        match mutation {
            "database" => changed.request.as_mut().unwrap().database = Some("other-db".into()),
            "point" => changed.observed_at = "2020-01-01T08:01:00.001Z".into(),
            "partition" => native.partition = SourcePartition::Target,
            _ => unreachable!(),
        }
        let rows = [&changed];
        assert!(
            RequestMemoryEvidence { context: &native, observations: &rows }.explain_in(None, access()).is_err(),
            "{mutation}"
        );
    }
}

#[test]
fn all_native_candidate_states_remain_distinct_and_do_not_compare_queue_positions() {
    for (next, message) in [
        (Some(true), "view.request_memory.queue.next"),
        (Some(false), "view.request_memory.queue.not_next"),
        (None, "view.request_memory.queue.unknown"),
    ] {
        let mut row = observation("waiting", ExecutionGrantState::Waiting);
        row.queue.next_candidate = next;
        row.queue.position = Some(Counter::new(0));
        let explained = explain_read(&[&row], None).unwrap();
        assert!(explained.entries[0].explanation.contains(&culprit_model::i18n::t(message, &[])));
        assert!(explained.entries[0].explanation.contains(&t!("view.request_memory.queue.position", position = "0")));
    }
}
