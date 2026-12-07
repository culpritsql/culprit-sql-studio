//! A retained event and its separately qualified history window.

use chrono::DateTime;
use culprit_model::{
    ErrorCode, GrammarProfile, Profile,
    plan::deadlock::{
        DeadlockPattern, DeadlockProcess, DeadlockResource, redact_processes_and_resources_in,
        redact_processes_for_grammar, redact_resources_for_grammar,
    },
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
    pub unavailable_error: Option<ErrorCode>,
}
impl EventHistoryDescription {
    pub fn is_valid(&self) -> bool {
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
    pub fn accepts(&self, at: &str) -> bool {
        let time = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        matches!((time(&self.from),time(at),time(&self.until)),(Some(from),Some(at),Some(until)) if from<=at && at<until)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        redact_processes_for_grammar(&mut self.processes, grammar);
        redact_resources_for_grammar(&mut self.resources, grammar);
    }
    pub fn redact_in(&mut self, profile: &Profile) {
        redact_processes_and_resources_in(&mut self.processes, &mut self.resources, profile);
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
    use super::*;

    #[test]
    fn retained_history_distinguishes_empty_partial_and_unavailable_windows() {
        let mut history = EventHistoryDescription {
            from: "2026-03-04T12:00:00Z".into(),
            until: "2026-03-04T12:01:00Z".into(),
            observed_at: "2026-03-04T12:01:01Z".into(),
            retained_from: None,
            history_complete: false,
            unavailable_error: None,
        };
        assert!(history.is_valid());
        assert!(history.accepts(&history.from));
        assert!(!history.accepts(&history.until));
        history.history_complete = true;
        assert!(!history.is_valid());
        history.retained_from = Some(history.from.clone());
        assert!(history.is_valid());
        history.unavailable_error = Some(ErrorCode::PermissionDenied);
        assert!(!history.is_valid());
        history.history_complete = false;
        history.retained_from = None;
        assert!(history.is_valid());
    }
}
