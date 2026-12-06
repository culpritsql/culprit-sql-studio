//! Retained native events describe what was observable, independently from historical completeness.
use super::{DateTime, Deserialize, ErrorCode, Serialize, TS, digest, valid_digest};
use crate::{DeadlockPattern, DeadlockProcess, DeadlockResource};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct EventHistoryDescription {
    pub from: String,
    pub until: String,
    pub observed_at: String,
    /// Earliest guaranteed retained timestamp. An earliest returned event does not establish this value.
    pub retained_from: Option<String>,
    /// False unless the native source establishes continuity throughout the requested history.
    pub history_complete: bool,
    /// Native event source unavailable during this window (for example an unconfigured database XE session);
    /// never interpreted as an empty deadlock history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unavailable_error: Option<crate::ErrorCode>,
}
impl EventHistoryDescription {
    pub(super) fn is_valid(&self) -> bool {
        let time = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        matches!((time(&self.from),time(&self.until),time(&self.observed_at)),(Some(from),Some(until),Some(at)) if from<until && until<=at)
            && self.retained_from.as_deref().is_none_or(|value| time(value).is_some())
            && (self.unavailable_error.is_none() || (!self.history_complete && self.retained_from.is_none()))
            && (!self.history_complete
                || self
                    .retained_from
                    .as_deref()
                    .and_then(time)
                    .zip(time(&self.from))
                    .is_some_and(|(retained, from)| retained <= from))
    }
    pub(super) fn accepts(&self, at: &str) -> bool {
        let time = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        matches!((time(&self.from),time(at),time(&self.until)),(Some(from),Some(at),Some(until)) if from<=at && at<until)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DeadlockEvent {
    /// Native file/buffer/event digest, established before redaction. Separate graphs have separate ordinals.
    pub position: String,
    pub file_id: String,
    pub file_offset: String,
    pub graph_ordinal: u32,
    pub at: String,
    pub processes: Vec<DeadlockProcess>,
    pub resources: Vec<DeadlockResource>,
    pub pattern: DeadlockPattern,
}
impl DeadlockEvent {
    pub fn redact_for_grammar(&mut self, grammar: &crate::dialect::GrammarProfile) {
        crate::deadlock::redact_processes_for_grammar(&mut self.processes, grammar);
    }
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.position)
            && valid_digest(&self.file_id)
            && self.file_offset.parse::<u64>().is_ok()
            && self.file_offset.len() <= 20
            && DateTime::parse_from_rfc3339(&self.at).is_ok()
            && !self.processes.is_empty()
            && self.processes.len() <= 4096
            && self.resources.len() <= 4096
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DateTime, DeadlockEvent, DeadlockPattern, DeadlockProcess, DeadlockResource, Deserialize, ErrorCode,
        EventHistoryDescription, Serialize, TS, digest, valid_digest,
    };

    #[test]
    fn scoped_deadlock_event_redaction_matches_saved_for_each_engine() {
        let mut expected = std::iter::repeat_n(
            r#"DeadlockEvent { position: "ed6328f29f59383652a9175656c8f9b86e543b537afec8294c57de48adfaf0b2", file_id: "44434769a1bae9da9d0a4764cfa54801e226209b4fd26c8d6759810b9435f2ed", file_offset: "1", graph_ordinal: 0, at: "2026-10-11T12:00:00Z", processes: [DeadlockProcess { id: "p1", session: None, victim: false, statement: Some("SELECT '?'"), procedure: None, login: None, host: None, application: None, database: None, isolation: None, wait_mode: None, log_used: None }], resources: [], pattern: Cycle }"#,
            6,
        );
        let event = DeadlockEvent {
            position: digest(b"sample-position"),
            file_id: digest(b"sample-file"),
            file_offset: "1".into(),
            graph_ordinal: 0,
            at: "2026-10-11T12:00:00Z".into(),
            processes: vec![DeadlockProcess {
                id: "p1".into(),
                statement: Some("SELECT 'sample'".into()),
                login: Some("sample-user".into()),
                ..Default::default()
            }],
            resources: vec![],
            pattern: DeadlockPattern::Cycle,
        };
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let mut scoped = event.clone();
            scoped.redact_for_grammar(owner.grammar());
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap(), "{owner:?}");
            assert!(scoped.processes[0].login.is_none());
        }
        assert!(expected.next().is_none());
    }
}
