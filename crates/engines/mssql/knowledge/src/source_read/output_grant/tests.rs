//! Which of the grants read later belongs to the request that waited for its client.
use super::*;
use crate::{
    request_work::memory::{ExecutionGrantState, NativeExecutionGrant},
    test_support::{
        page_waits::reference,
        request_memory::{associated, context, observation},
    },
};
use culprit_model::NativeIdentity;
use culprit_protocol::NativeRecordIdentity;

const ASKED_AT: &str = "2020-01-01T08:00:59Z";

/// The session holds memory while its client reads the results.
fn grant(session: &str) -> NativeExecutionGrant {
    let mut row: NativeExecutionGrant = observation(session, ExecutionGrantState::Granted);
    associated(&mut row);
    row.resource = Some(
        NativeIdentity::new("2")
            .qualified("resource_semaphore_id", "0")
            .qualified("kind", "sql-server-resource-governor"),
    );
    row.request.as_mut().unwrap().wait = Some(ActivityWait {
        class: None,
        native_type: Some("ASYNC_NETWORK_IO".into()),
        elapsed_ms: Some(Counter::new(3000)),
        owners: vec![],
        identified_resources: vec![],
        resources: None,
    });
    row
}

fn receipt(row: &NativeExecutionGrant, ordinal: u32) -> DiagnosticEvidenceRef {
    reference(NativeRecordIdentity::Operational { source: row.source.clone(), key: row.key().unwrap() }, ordinal)
}

#[test]
fn the_grant_of_the_asked_request_is_the_subject_and_the_others_are_peers() {
    let (peer, own) = (grant("41"), grant("42"));
    let original = own.request.clone().unwrap();
    let request = ActivityRequestFocus {
        parent: reference(NativeRecordIdentity::Activity(original.key.clone()), 0),
        target: context().target,
        partition: context().partition,
        database_writable: Some(true),
        source: culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE.into(),
        epoch: Some("synthetic-native-epoch".into()),
        original_observed_at: ASKED_AT.into(),
        statement_identity: original.statement_identity.clone(),
        original,
    };
    let receipts = [receipt(&peer, 0), receipt(&own, 1)];
    let read = SnapshotReceipts {
        basis: request.parent.clone(),
        basis_context: NativeReadContext {
            observed_from: ASKED_AT.into(),
            observed_until: ASKED_AT.into(),
            ..context()
        },
        result: receipts[0].capture_ref(),
        result_context: context(),
        source_state: SourceState::Collected,
    };
    let grants = [(&receipts[0], &peer), (&receipts[1], &own)];
    let answer = OutputGrantRetentionAnswer::from_grants(read, &request, &grants).unwrap();
    assert_eq!(answer.subject.as_ref(), Some(&receipts[1]));
    assert_eq!(answer.peers, receipts[..1]);
    assert_eq!(answer.observed_output_wait_ms, Some(Counter::new(3000)));

    // A saved answer whose rows were all kept can't have lost one. A partial one can.
    assert!(answer.verify_selection(&request, 2, true, &grants).unwrap().is_some());
    assert!(answer.verify_selection(&request, 2, false, &grants[1..]).unwrap().is_some());
    assert!(answer.verify_selection(&request, 2, true, &grants[1..]).is_err());
}
