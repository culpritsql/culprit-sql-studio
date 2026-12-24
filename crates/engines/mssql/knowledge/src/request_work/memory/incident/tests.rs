//! Which holder of query memory is blamed for a request that waits for it.
use super::*;
use crate::{
    activity::session_context::MssqlSessionContext,
    plan_cache::runtime::CachedStatementContext,
    request_work::memory::{ExecutionGrantState, NativeExecutionGrant},
    test_support::{
        page_waits::reference,
        request_memory::{access, associated, context, observation},
    },
};
use culprit_model::NativeIdentity;
use culprit_protocol::{NativeRecordIdentity, activity::ActivityWait, derived_diagnosis::DerivedQueryIdentity};

type Incident = IncidentExplanation<DerivedIncidentQuery<MssqlSessionContext, CachedStatementContext>>;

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

fn explain(affected: &NativeExecutionGrant, rows: &[NativeExecutionGrant]) -> Incident {
    let receipt = |(row, ordinal): (&NativeExecutionGrant, u32)| {
        let key = NativeRecordIdentity::Operational { source: row.source.clone(), key: row.key().unwrap() };
        reference(key, ordinal)
    };
    let receipts = rows.iter().zip(0..).map(receipt).collect::<Vec<_>>();
    let recorded = receipts.iter().zip(rows).collect::<Vec<_>>();
    let coverage = StateSourceCoverage::observed(rows[0].source.clone(), rows.len() as u32, true);
    reservations(&affected.key().unwrap(), &context(), &coverage, true, &recorded, access()).unwrap()
}

fn sessions(queries: &[DerivedIncidentQuery<MssqlSessionContext, CachedStatementContext>]) -> Vec<&str> {
    queries
        .iter()
        .map(|query| match query.identity.as_ref().unwrap() {
            DerivedQueryIdentity::Activity { actor, .. } => actor.session.id.as_str(),
            _ => panic!("a memory incident names requests"),
        })
        .collect()
}

#[test]
fn only_the_holder_whose_client_reads_slowly_is_blamed_and_every_holder_is_listed() {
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
    assert_eq!(sessions(&incident.culprits), ["42"]);
    assert_eq!(sessions(&incident.candidates), ["42", "43"]);
}
