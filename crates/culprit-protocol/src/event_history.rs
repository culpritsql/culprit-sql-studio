//! A retained event and its separately qualified history window.

use culprit_model::{
    ErrorCode, MeasurementScope, Profile, ResolvedEngine, Result, parse_utc_instant,
    plan::deadlock::{Deadlock, DeadlockPattern, DeadlockProcess, DeadlockResource, redact_processes_and_resources_in},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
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
        self.duration().is_some()
    }

    /// The native clock bounds the evidence. Keep its precision until formatting the report.
    pub fn duration(&self) -> Option<Duration> {
        let from = parse_utc_instant(&self.from).ok()?;
        let until = parse_utc_instant(&self.until).ok()?;
        let observed_at = parse_utc_instant(&self.observed_at).ok()?;
        let retained_from = self.retained_from.as_deref().map(parse_utc_instant).transpose().ok()?;
        if from >= until
            || until > observed_at
            || self.unavailable_error.is_some() && (self.history_complete || retained_from.is_some())
            || self.history_complete && retained_from.is_none_or(|retained| retained > from)
        {
            return None;
        }
        (until - from).to_std().ok()
    }

    pub fn accepts(&self, at: &str) -> bool {
        matches!((parse_utc_instant(&self.from), parse_utc_instant(at), parse_utc_instant(&self.until)),
            (Ok(from), Ok(at), Ok(until)) if from <= at && at < until)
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
    /// Position and graph ordinal distinguish simultaneous events even after redaction aliases their labels.
    pub fn graph(&self, source: &str, scope: MeasurementScope, owner: ResolvedEngine) -> Result<Deadlock> {
        if !self.is_valid() {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")));
        }
        let mut graph = Deadlock::new(source, Some(self.at.clone()), self.processes.clone(), self.resources.clone());
        graph.id = culprit_model::plan::digest(
            format!("retained-deadlock-v1:{}:{}", self.position, self.graph_ordinal).as_bytes(),
        );
        culprit_model::deadlock::classify_retained_in(owner.spec(), &mut graph, scope);
        culprit_model::deadlock::redact_in(&mut graph, owner.spec());
        Ok(graph)
    }

    pub fn redact_in(&mut self, profile: &Profile) {
        redact_processes_and_resources_in(&mut self.processes, &mut self.resources, profile);
    }
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.position)
            && valid_digest(&self.file_id)
            && self.file_offset.parse::<u64>().is_ok()
            && self.file_offset.len() <= 20
            && parse_utc_instant(&self.at).is_ok()
            && !self.processes.is_empty()
            && self.processes.len() <= 4096
            && self.resources.len() <= 4096
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_deadlock_clock_uses_exact_instants_and_rejects_unrepresentable_subseconds() {
        let mut history = EventHistoryDescription {
            from: "2026-03-04T14:00:00+02:00".into(),
            until: "2026-03-04T12:00:00.000000001Z".into(),
            observed_at: "2026-03-04T12:01:01Z".into(),
            retained_from: Some("2026-03-04T12:00:00Z".into()),
            history_complete: true,
            unavailable_error: None,
        };
        assert_eq!(history.duration(), Some(Duration::from_nanos(1)));
        assert!(history.accepts("2026-03-04T12:00:00Z"));
        assert!(!history.accepts("2026-03-04T12:00:00.000000001Z"));
        assert!(!history.accepts("2026-03-04T12:00:00.0000000001Z"));
        history.until = "2026-03-04T12:00:00.0000000011Z".into();
        assert_eq!(history.duration(), None);
        history.until = "2026-03-04T12:00:00Z".into();
        assert_eq!(history.duration(), None);
    }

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
