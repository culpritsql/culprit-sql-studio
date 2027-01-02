//! Bind PostgreSQL's plans, locks and sessions to what an open connection shows.
use culprit_core::{
    LiveState, LockWait,
    blocking::{NativeLockEvidence, analyze_in},
    model::FinishedRead,
};
use culprit_model::{Engine, EngineRefusal, Result, plan::PlanWire};
use culprit_portable_roster::BuiltinPlan;
use culprit_postgres_knowledge::{backend_activity::LiveSessions, relation_locks::PostgresLockPoint};
use culprit_postgres_portable::{ID, plan::OwnerFacts};
use culprit_protocol::activity::LockWait as NativeLockWait;

/// Attach a plan finalized by its native owner to the host report.
pub(crate) fn bind_plan(plan: PlanWire<OwnerFacts>) -> Result<BuiltinPlan> {
    if plan.engine_id() != &ID {
        return Err(EngineRefusal::InvalidSource.into());
    }
    let (portable, _) = plan.into_parts();
    BuiltinPlan::new(portable)
}

pub(crate) fn bind_backend_lock(lock: NativeLockWait<PostgresLockPoint>) -> LockWait {
    lock.map_native(NativeLockEvidence::Postgres)
}

pub(crate) fn bind_sessions(owner: Engine, read: LiveSessions) -> LiveState {
    let waits = read.wait_stats();
    let locks = read.locks.into_iter().map(bind_backend_lock).collect::<Vec<_>>();
    let blocking = analyze_in(owner.spec(), &read.sessions, &locks, &read.unresolved_owners);
    LiveState {
        finished: FinishedRead {
            notes_beside_blocking: read.blocking_is_complete,
            unseen_sessions: read.unseen_sessions,
            ..Default::default()
        },
        taken_at: read.taken_at,
        sessions: read.sessions,
        waits,
        blocking,
        session_actions: read.session_actions,
        session_action_route: None,
        session_actions_note: read.session_actions_note,
        notes: culprit_checks::blocking::with_missing_parts(read.notes, &read.missing),
        session_census: None,
        activity_census: None,
    }
}
