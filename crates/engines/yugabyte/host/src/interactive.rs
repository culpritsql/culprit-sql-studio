//! Bind YugabyteDB's plans, sessions and progress to what an open connection shows.
use culprit_core::{LiveState, QueryProgress, blocking::analyze_in};
use culprit_model::{Engine, EngineRefusal, Result};
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan};
use culprit_yugabyte_knowledge::{
    ID,
    interactive::{YsqlProgress, YsqlSessions},
    plan_capture::YugabytePlan,
};

/// Attach a plan finalized by its native owner to the host report.
pub(crate) fn bind_plan(plan: YugabytePlan) -> Result<BuiltinPlan> {
    if plan.engine_id() != &ID {
        return Err(EngineRefusal::InvalidSource.into());
    }
    let (portable, native) = plan.into_parts();
    BuiltinPlan::from_parts(portable, native.map(|facts| AnyNativePlan::Yugabyte(Box::new(facts))))
}

pub(crate) fn bind_sessions(owner: Engine, read: YsqlSessions) -> LiveState {
    let waits = read.locks.into_iter().map(|lock| lock.map_native(|never| match never {})).collect::<Vec<_>>();
    let blocking = analyze_in(owner.spec(), &read.sessions, &waits, &read.unresolved_owners);
    LiveState {
        finished: Default::default(),
        taken_at: read.taken_at,
        sessions: read.sessions,
        blocking,
        notes: culprit_checks::blocking::with_missing_parts(read.notes, &read.missing),
        session_actions: read.session_actions,
        session_actions_note: read.session_actions_note,
        waits: vec![],
        activity_census: None,
        session_census: None,
        session_action_route: None,
    }
}
pub(crate) fn bind_progress(read: YsqlProgress) -> QueryProgress {
    read.into_query_progress(bind_plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_yugabyte_transaction_that_blocks_without_a_session_is_called_a_transaction() {
        use culprit_protocol::{ActivityWaitOwner, TransactionWaitOwner};
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&ID).unwrap();
        let blocker = ActivityWaitOwner::Transaction { native_id: "a1b2".into(), owner: TransactionWaitOwner::Active };
        let waiter = serde_json::json!({ "id": "waiter", "state": "active", "blocked_by": "a1b2" });
        let read = YsqlSessions {
            taken_at: "2026-01-01T00:00:00Z".into(),
            sessions: vec![serde_json::from_value(waiter).unwrap()],
            locks: vec![],
            unresolved_owners: vec![blocker.clone()],
            notes: vec![],
            missing: vec![],
            session_actions: vec![],
            session_actions_note: None,
        };
        let chain = bind_sessions(owner, read).blocking.unwrap().chains.remove(0);
        assert_eq!(chain.tree.owner, Some(blocker));
        assert_eq!(chain.headline, "A transaction is reported as blocking 1 session.");
    }
}
