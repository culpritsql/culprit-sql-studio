//! A long queue can publish the most expensive queries early. A second pass
//! finishes the rest. Recompiles get at most one refresh within the same turn.
use super::{parse_time, state_failed};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{Result, TelemetryInterval, locate_error};
use culprit_protocol::query_definitions::hydration::MissingBody;
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

const CATCH_UP_SLICE: TimeDelta = TimeDelta::minutes(12);
const MAX_TURN: TimeDelta = TimeDelta::minutes(55);
const CLOSE_RESERVE: TimeDelta = TimeDelta::minutes(5);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Turn {
    deadline: DateTime<Utc>,
    phase: Phase,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Phase {
    Priority { end: NonZeroUsize },
    Remaining,
    Refresh,
}

impl Turn {
    pub fn first(
        interval: &TelemetryInterval,
        now: DateTime<Utc>,
        missing: &[MissingBody],
        page_rows: u32,
    ) -> Result<Self> {
        let until = parse_time(&interval.until)?;
        let span = until - parse_time(&interval.from)?;
        if span <= TimeDelta::zero() {
            return Err(locate_error!(state_failed()));
        }
        // Reserve time before the next close only while that close is ahead.
        // Once it has passed, the native interval width no longer measures
        // how long separate text and plan admissions can take.
        let next_close = (until - now) + span;
        let duration = if next_close <= TimeDelta::zero() {
            CATCH_UP_SLICE
        } else {
            let reserve = CLOSE_RESERVE.min(span / 4);
            (next_close - reserve).clamp(TimeDelta::zero(), MAX_TURN)
        };
        let deadline = now.checked_add_signed(duration).ok_or_else(|| locate_error!(state_failed()))?;
        let priority = missing.iter().take_while(|row| row.priority).count();
        let phase = match NonZeroUsize::new(priority) {
            Some(end) if missing.len() - priority >= page_rows as usize => Phase::Priority { end },
            _ => Phase::Remaining,
        };
        Ok(Self { deadline, phase })
    }

    pub fn boundary(&self, count: usize) -> usize {
        match self.phase {
            Phase::Priority { end } => end.get(),
            _ => count,
        }
    }

    pub fn within_deadline(&self, now: DateTime<Utc>) -> bool {
        now < self.deadline
    }

    pub fn last_pass(self) -> Option<Self> {
        (!matches!(self.phase, Phase::Refresh)).then_some(Self { phase: Phase::Refresh, ..self })
    }

    pub fn following(self) -> Option<Self> {
        match self.phase {
            Phase::Priority { .. } => Some(Self { phase: Phase::Remaining, ..self }),
            _ => self.last_pass(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::query_definitions::hydration::{BodyKind, BodyVersion};

    fn missing(priority: bool) -> MissingBody {
        let version = BodyVersion {
            kind: BodyKind::Plan,
            native_id: "1".into(),
            identity: culprit_model::plan::digest(b"identity"),
            digest: culprit_model::plan::digest(b"version"),
            source_bytes: 420,
        };
        MissingBody { priority, version }
    }

    fn hour(end: DateTime<Utc>) -> TelemetryInterval {
        TelemetryInterval {
            native_id: "7".into(),
            from: (end - TimeDelta::hours(1)).to_rfc3339(),
            until: end.to_rfc3339(),
        }
    }

    #[test]
    fn large_queues_expose_the_top_tier_before_draining_every_plan_without_renewing_the_deadline() {
        let end = parse_time("2026-12-01T10:00:00Z").unwrap();
        let now = end + TimeDelta::minutes(8);
        let mut queue = vec![missing(true); 3];
        queue.extend(vec![missing(false); 250]);
        let priority = Turn::first(&hour(end), now, &queue, 250).unwrap();
        assert_eq!(priority.boundary(queue.len()), 3);
        let remaining = priority.following().unwrap();
        assert_eq!(remaining.boundary(250), 250);
        let refresh = remaining.following().unwrap();
        assert!(refresh.following().is_none());
        for turn in [priority, remaining, refresh] {
            assert!(turn.within_deadline(end + TimeDelta::minutes(54)));
            assert!(!turn.within_deadline(end + TimeDelta::minutes(55)));
        }
    }

    #[test]
    fn a_late_start_does_not_push_the_deadline_into_the_next_hour() {
        let end = parse_time("2026-12-01T10:00:00Z").unwrap();
        let now = end + TimeDelta::minutes(58);
        let turn = Turn::first(&hour(end), now, &[missing(true)], 250).unwrap();
        assert!(!turn.within_deadline(now));
    }

    #[test]
    fn small_queues_skip_the_priority_pass_and_catch_up_does_not_hold_the_next_hour() {
        let end = parse_time("2026-12-01T10:00:00Z").unwrap();
        let now = end + TimeDelta::hours(1);
        let queue = [missing(true), missing(false)];
        let turn = Turn::first(&hour(end), now, &queue, 250).unwrap();
        assert_eq!(turn.boundary(queue.len()), queue.len());
        assert!(turn.following().unwrap().following().is_none());
        assert!(!turn.within_deadline(now + CATCH_UP_SLICE));
    }
}
