//! Settled interactive reads from native YSQL sessions.
use crate::plan_capture::YugabytePlan;
use culprit_protocol::{Session, activity::LockWait};
use std::convert::Infallible;
pub struct YsqlSessions {
    pub taken_at: String,
    pub sessions: Vec<Session>,
    pub locks: Vec<LockWait<Infallible>>,
    pub notes: Vec<String>,
    pub session_actions: Vec<culprit_model::SessionAction>,
    pub session_actions_note: Option<String>,
}
#[derive(Default)]
pub struct YsqlProgress {
    pub session: String,
    pub taken_at: String,
    pub running: Option<bool>,
    pub state: Option<String>,
    pub wait: Option<String>,
    pub elapsed_ms: Option<f64>,
    pub statement: Option<String>,
    pub phase: Option<String>,
    pub note: Option<String>,
    pub plan: Option<YugabytePlan>,
}
