use super::*;
use culprit_model::identity::{BlockingRequestState, FocusedRequestMembership};
use culprit_protocol::activity::BlockingClosureStatus;

const LATER: &str = "2026-11-15T10:00:02.000003Z";

async fn focused(complete: bool, reused: bool) -> (backend_activity::BlockingRead, Vec<String>) {
    let host = Host { lock_at: LATER, lock_complete: complete, ..Host::cases(160_000).next().unwrap() };
    let mut seen = Seen::on(host).await.unwrap();
    if reused {
        seen.actor.request.as_mut().unwrap().generation = "2026-11-15T08:30:00Z".into();
    }
    let mut session = Session { host, sent: vec![], allowance: QueryAllowance::of(u32::MAX) };
    let selection = locks::BlockingSelection {
        origin: seen.origin(),
        original_database_oid: Some("16384"),
        budget: &CollectionBudget::default(),
        grammar: fixture_owner().grammar(),
    };
    let result = locks::capture(&mut session, HOST, PORT, selection, None, Ok(None)).await.unwrap();
    (result, session.sent)
}

#[tokio::test]
async fn late_lock_evidence_extends_the_observation_and_only_an_incomplete_list_limits_the_closure() {
    for (complete, expected) in
        [(true, BlockingClosureStatus::Observed), (false, BlockingClosureStatus::LockEvidenceLimit)]
    {
        let (read, _) = focused(complete, false).await;
        assert_eq!(read.outcome.membership, FocusedRequestMembership::Observed);
        assert_eq!(read.request_end, BlockingRequestState::SameStatement);
        assert_eq!(read.closure.status, expected);
        let last = UtcInstant::parse(LATER).unwrap();
        assert_eq!(UtcInstant::parse(&read.frame.context.observed_until).unwrap(), last);
        assert_eq!(UtcInstant::parse(&read.frame.snapshot.observed_until).unwrap(), last);
    }
}

#[tokio::test]
async fn a_new_request_waiting_in_the_old_session_cannot_supply_the_original_blockers() {
    let (read, sent) = focused(true, true).await;
    assert_eq!(read.outcome.membership, FocusedRequestMembership::NotObserved);
    assert_eq!(read.closure.status, BlockingClosureStatus::NotRead);
    assert!(read.frame.rows.is_empty());
    assert!(!sent.contains(&backend_activity::blocking_edges_sql()));
}
