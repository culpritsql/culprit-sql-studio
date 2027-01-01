//! A retained event and its separately qualified history window.

use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{
    Digest, Engine, ErrorCode, MeasurementScope, Profile, Result, parse_utc_instant,
    plan::deadlock::{Deadlock, DeadlockPattern, DeadlockProcess, DeadlockResource, redact_processes_and_resources_in},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};
use ts_rs::TS;

/// An event can need so long until a reader sees it. So a window that goes on with the next read ends this long ago.
pub const EVENTS_ARRIVE_WITHIN: TimeDelta = TimeDelta::seconds(10);

/// From when until when a read looks for events.
pub type EventWindow = (DateTime<Utc>, DateTime<Utc>);

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EventHistoryDescription {
    pub from: String,
    pub until: String,
    pub observed_at: String,
    /// Earliest guaranteed retained timestamp. An earliest returned event does not establish this value.
    pub retained_from: Option<String>,
    /// Set when the read stopped early: only what happened before this instant has been read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub read_until: Option<String>,
    /// Where the next read of this source goes on. Only the source itself can interpret it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub next: Option<String>,
    /// False unless the native source establishes continuity throughout the requested history.
    pub history_complete: bool,
    /// Native event source unavailable during this window (for example an unconfigured database XE session);
    /// never interpreted as an empty deadlock history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unavailable_error: Option<ErrorCode>,
}
impl EventHistoryDescription {
    /// The window of a read on a server where it is `now`. Whoever asked has another clock, and the times of the events are
    /// the server's. A window that is over there stays as it is, also if it was over only now: whoever asks right after a
    /// deadlock gets it. If its end is still to come, it ends ten seconds ago, because the next read begins there and some
    /// sources read nothing twice. If all of it is still to come, it is as long as asked for. A read that goes on from a place
    /// takes whatever is new, also on a server that is ahead. `None` if the server's time can't be true.
    pub fn window_on_the_servers_clock(
        (from, until): EventWindow,
        goes_on: bool,
        now: DateTime<Utc>,
    ) -> Option<EventWindow> {
        let is_over = !goes_on && until <= now;
        let end = if is_over { until } else { now.checked_sub_signed(EVENTS_ARRIVE_WITHIN)? };
        let begin = if from < end { from } else { end.checked_sub_signed(until - from)? };
        Some((begin, end))
    }

    pub fn is_valid(&self) -> bool {
        self.duration().is_some()
    }

    /// The native clock bounds the evidence. Keep its precision until formatting the report.
    pub fn duration(&self) -> Option<Duration> {
        let from = parse_utc_instant(&self.from).ok()?;
        let until = parse_utc_instant(&self.until).ok()?;
        let observed_at = parse_utc_instant(&self.observed_at).ok()?;
        let retained_from = self.retained_from.as_deref().map(parse_utc_instant).transpose().ok()?;
        let read_until = self.read_until.as_deref().map(parse_utc_instant).transpose().ok()?;
        if from >= until
            || until > observed_at
            || read_until.is_some_and(|read| read < from || read >= until || self.history_complete)
            || self.next.as_deref().is_some_and(|next| !valid_position(next))
            || self.unavailable_error.is_some()
                && (self.history_complete || retained_from.is_some() || read_until.is_some())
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
/// The limit of a position in a source of events. It belongs to every request that goes on from there.
const MAX_POSITION_BYTES: usize = 64 * 1024;

pub(crate) fn valid_position(position: &str) -> bool {
    !position.is_empty() && position.len() <= MAX_POSITION_BYTES
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DeadlockEvent {
    /// The ID of the report, the same as in the app and in a file. With a single deadlock in it, that one has it, too.
    pub position: String,
    pub file_id: String,
    pub file_offset: String,
    /// How many with the same ID came before it in this read.
    pub graph_ordinal: u32,
    pub at: String,
    pub processes: Vec<DeadlockProcess>,
    pub resources: Vec<DeadlockResource>,
    pub pattern: DeadlockPattern,
}
impl DeadlockEvent {
    /// A source can have an event twice. The number tells such rows of one read apart, and the deadlock keeps its ID.
    pub fn number_look_alikes(read: &mut [Self]) {
        let mut before = BTreeMap::new();
        for event in read {
            let count = before.entry(event.position.clone()).or_default();
            event.graph_ordinal = *count;
            *count += 1;
        }
    }

    /// The deadlocks of this report. A server can write one report for all that it finds at once.
    pub fn deadlocks(&self, source: &str, scope: MeasurementScope, owner: Engine) -> Result<Vec<Deadlock>> {
        let explain = |deadlock: &mut Deadlock| Self::explain(deadlock, scope, owner);
        Ok(self.graph(source, scope, owner)?.separate(explain))
    }

    /// The whole report as one graph.
    pub fn graph(&self, source: &str, scope: MeasurementScope, owner: Engine) -> Result<Deadlock> {
        if !self.is_valid() {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")));
        }
        let id = Digest::parse(&self.position)?;
        let mut graph =
            Deadlock::with_id(id, source, Some(self.at.clone()), self.processes.clone(), self.resources.clone());
        Self::explain(&mut graph, scope, owner);
        Ok(graph)
    }

    fn explain(deadlock: &mut Deadlock, scope: MeasurementScope, owner: Engine) {
        culprit_model::deadlock::classify_retained_in(owner.spec(), deadlock, scope);
        culprit_model::deadlock::redact_in(deadlock, owner.spec());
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
    fn a_deadlock_that_a_source_has_twice_keeps_its_id_and_gets_a_number() {
        let event = |id: &str| DeadlockEvent {
            position: Digest::sha256(id.as_bytes()).into_string(),
            file_id: Digest::sha256(b"file").into_string(),
            file_offset: "512".into(),
            graph_ordinal: 7,
            at: "2026-03-04T12:00:00Z".into(),
            processes: vec![DeadlockProcess::default()],
            resources: vec![],
            pattern: DeadlockPattern::Cycle,
        };
        let mut read = [event("first"), event("second"), event("first")];
        DeadlockEvent::number_look_alikes(&mut read);
        assert_eq!(read.each_ref().map(|event| event.graph_ordinal), [0, 0, 1]);
        assert_eq!(read[0].position, read[2].position);
    }

    #[test]
    fn retained_deadlock_clock_uses_exact_instants_and_rejects_unrepresentable_subseconds() {
        let mut history = EventHistoryDescription {
            from: "2026-03-04T14:00:00+02:00".into(),
            until: "2026-03-04T12:00:00.000000001Z".into(),
            observed_at: "2026-03-04T12:01:01Z".into(),
            retained_from: Some("2026-03-04T12:00:00Z".into()),
            history_complete: true,
            read_until: None,
            next: None,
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
            read_until: None,
            next: None,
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

    #[test]
    fn a_window_is_on_the_servers_clock_and_only_goes_past_its_end_from_a_place_on() {
        let at = |time: &str| parse_utc_instant(&format!("2026-03-04T{time}Z")).unwrap();
        let asked = (at("11:51:50"), at("11:59:50"));
        for (now, goes_on, from, until) in [
            ("12:00:07", false, "11:51:50", "11:59:50"),
            ("12:00:07", true, "11:51:50", "11:59:57"),
            ("11:59:52", false, "11:51:50", "11:59:50"),
            ("11:59:50", false, "11:51:50", "11:59:50"),
            ("11:59:50", true, "11:51:50", "11:59:40"),
            ("11:59:49.999", false, "11:51:50", "11:59:39.999"),
            ("11:59:30", false, "11:51:50", "11:59:20"),
            ("11:59:30", true, "11:51:50", "11:59:20"),
            ("11:00:00", false, "10:51:50", "10:59:50"),
            ("11:00:00", true, "10:51:50", "10:59:50"),
            ("13:00:00", false, "11:51:50", "11:59:50"),
            ("13:00:00", true, "11:51:50", "12:59:50"),
        ] {
            let window = EventHistoryDescription::window_on_the_servers_clock(asked, goes_on, at(now));
            assert_eq!(window, Some((at(from), at(until))), "it is {now} there and 12:00 here, {goes_on}");
        }
        for now in [DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MIN_UTC + EVENTS_ARRIVE_WITHIN] {
            assert_eq!(EventHistoryDescription::window_on_the_servers_clock(asked, false, now), None);
        }
    }

    #[test]
    fn a_read_that_stopped_early_ends_inside_its_window_and_names_where_the_next_one_goes_on() {
        let stopped = |at: &str| EventHistoryDescription {
            from: "2026-03-04T12:00:00Z".into(),
            until: "2026-03-04T12:01:00Z".into(),
            observed_at: "2026-03-04T12:01:01Z".into(),
            retained_from: None,
            history_complete: false,
            read_until: Some(at.into()),
            next: Some("position".into()),
            unavailable_error: None,
        };
        let history = stopped("2026-03-04T12:00:30Z");
        assert!(history.is_valid());
        for outside in ["2026-03-04T11:59:59Z", "2026-03-04T12:01:00Z", "later"] {
            assert!(!stopped(outside).is_valid(), "{outside}");
        }
        for next in [String::new(), "p".repeat(MAX_POSITION_BYTES + 1)] {
            assert!(!EventHistoryDescription { next: Some(next), ..history.clone() }.is_valid());
        }
        assert!(!EventHistoryDescription { unavailable_error: Some(ErrorCode::Unsupported), ..history }.is_valid());
    }
}
