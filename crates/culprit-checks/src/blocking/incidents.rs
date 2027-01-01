//! The incidents that a poll of the sessions opens on every engine. [`worth_a_case`](super::worth::worth_a_case) holds each
//! of them against its limit.
use culprit_check_kit::{
    incident_limit::{IncidentLimit, WaitLimit},
    shared_incident::{NameInHistory, SharedIncident},
    who,
};
use culprit_protocol::{
    ActivityCondition,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::SharedTrigger,
};

/// The poll with everybody who runs something shows when it's over. No session survives the process, and neither do its
/// request, its transaction and its locks.
const NO_SESSION_SURVIVES: IncidentRecovery = IncidentRecovery::CompleteScope(AfterRestart::Over);

/// The policy of the polls says from when on they see it at all.
const BY_POLICY: IncidentLimit = IncidentLimit::Decided("the request runs or waits for as long as the policy says");

/// Sessions wait behind one that has the lock.
pub const LOCK_WAIT: SharedIncident = SharedIncident {
    of: TroubleOf::Database,
    trigger: SharedTrigger::LockWait,
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: who::LOCK_HOLDER,
    over: NO_SESSION_SURVIVES,
    name: NameInHistory::Kind("lock"),
};

/// Something other than a lock blocks a request.
const BLOCKED: SharedIncident = SharedIncident {
    of: TroubleOf::Database,
    trigger: SharedTrigger::LockWait,
    limit: BY_POLICY,
    responsible: who::LOCK_HOLDER,
    over: NO_SESSION_SURVIVES,
    name: NameInHistory::Kind("blocked"),
};

/// A session runs nothing, and others wait for what it still has.
const IDLE_BLOCKER: SharedIncident = SharedIncident {
    of: TroubleOf::Database,
    trigger: SharedTrigger::LockWait,
    limit: BY_POLICY,
    responsible: who::LOCK_HOLDER,
    over: NO_SESSION_SURVIVES,
    name: NameInHistory::Kind("idle-blocker"),
};

const LONG_REQUEST: SharedIncident = SharedIncident {
    of: TroubleOf::Database,
    trigger: SharedTrigger::LongRequest,
    limit: BY_POLICY,
    responsible: who::LONG_REQUEST,
    over: NO_SESSION_SURVIVES,
    name: NameInHistory::Kind("long-running"),
};

/// A request has rows that its client doesn't take. The poll says nothing about memory, and only one of the engines
/// measures it afterwards.
pub const CLIENT_WAIT: SharedIncident = SharedIncident {
    of: TroubleOf::Database,
    trigger: SharedTrigger::ClientWait,
    limit: IncidentLimit::Wait(WaitLimit::CLIENT),
    responsible: who::CLIENT,
    over: NO_SESSION_SURVIVES,
    name: NameInHistory::Kind("client-output"),
};

/// The incident of a request that a policy reports.
pub fn of(condition: ActivityCondition) -> &'static SharedIncident {
    match condition {
        ActivityCondition::Blocked => &BLOCKED,
        ActivityCondition::IdleBlocker => &IDLE_BLOCKER,
        ActivityCondition::LongRunning => &LONG_REQUEST,
    }
}
