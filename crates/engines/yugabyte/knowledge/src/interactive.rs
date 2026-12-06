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

/// Append the YugabyteDB unplanned-progress wording when an estimated plan cannot be attached.
pub fn append_unplanned_note(existing: Option<&str>) -> String {
    let unplanned = culprit_model::t!("provider.yugabyte.progress.unplanned");
    format!("{} {unplanned}", existing.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_unplanned_note_preserves_existing_note_and_adds_yugabyte_wording() {
        let bare = append_unplanned_note(None);
        assert!(bare.starts_with(' '));
        assert!(bare.trim().len() > 1);
        let combined = append_unplanned_note(Some("Existing note."));
        assert!(combined.starts_with("Existing note. "));
    }
}
