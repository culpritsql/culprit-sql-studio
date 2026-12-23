//! What the archive has and the warehouse doesn't, and how long that can go on.
use super::readiness::{Reason, ReasonCode};
use culprit_evidence::delivery::pending::MAX_PENDING_RANGES;
use culprit_model::{format, t};
use culprit_protocol::DeliveryBacklog;
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

/// The archive lists every range until the warehouse has it, and takes no other once the list is full.
const MOST: u32 = MAX_PENDING_RANGES as u32;
/// Early enough for an operator to act, and more than a batching window leaves.
const BEHIND: u32 = MOST / 4;

const COUNT_EVERY: Duration = Duration::from_secs(5 * 60);
/// Most reads come in rounds of several minutes, so a shorter time says little about the growth.
const SHORTEST: Duration = Duration::from_secs(10 * 60);
const LONGEST: Duration = Duration::from_secs(60 * 60);

#[derive(Clone)]
pub(super) struct Undelivered {
    store: &'static str,
    pub backlog: DeliveryBacklog,
    /// The counts of the last hour, oldest first.
    pub earlier: VecDeque<(Instant, u32)>,
}

impl Undelivered {
    pub fn new(store: &'static str) -> Self {
        Self { store, backlog: DeliveryBacklog::default(), earlier: VecDeque::new() }
    }

    pub fn update(&mut self, backlog: DeliveryBacklog, now: Instant) {
        self.backlog = backlog;
        self.earlier.retain(|(at, _)| now.duration_since(*at) <= LONGEST);
        if self.earlier.back().is_none_or(|(at, _)| now.duration_since(*at) >= COUNT_EVERY) {
            self.earlier.push_back((now, self.count()));
        }
    }

    /// One that was set aside stays on the archive's list.
    fn count(&self) -> u32 {
        self.backlog.pending.saturating_add(self.backlog.quarantined)
    }

    pub fn reason(&self, now: Instant) -> Option<Reason> {
        let (count, store) = (self.count(), self.store);
        if count < BEHIND {
            return None;
        }
        let limit = format::count(f64::from(MOST));
        let mut text = if count < MOST {
            let count = format::count(f64::from(count));
            t!("collector.ready.delivery_behind", count = count, limit = limit, store = store)
        } else {
            t!("collector.ready.delivery_full", limit = limit, store = store)
        };
        if let Some(oldest) = self.backlog.oldest_pending_collection_ms {
            let waited = crate::clock::now().timestamp_millis().saturating_sub(oldest).max(0);
            let waited = format::duration(waited as f64);
            text = format!("{text} {}", t!("collector.ready.delivery_oldest", waited = waited));
        }
        if count < MOST {
            text = format!("{text} {}", self.outlook(now));
        }
        Some(Reason::new(ReasonCode::DeliveryBehind, text))
    }

    /// When the list will be full, if it goes on growing as it was seen to.
    fn outlook(&self, now: Instant) -> String {
        let count = self.count();
        let known = self.earlier.front().map(|(at, earlier)| (now.duration_since(*at), *earlier));
        let Some((seen_for, first)) = known.filter(|(seen_for, _)| *seen_for >= SHORTEST) else {
            return t!("collector.ready.delivery_growth_unknown");
        };
        // The latest count can be the one of right now, which says nothing about a list that has begun to shrink.
        let before = self.earlier.iter().rev().find(|(at, _)| now.duration_since(*at) >= COUNT_EVERY);
        if count <= first || before.is_some_and(|(_, before)| count <= *before) {
            return t!("collector.ready.delivery_steady");
        }
        let seen_for = seen_for.as_millis() as f64;
        let left = seen_for * f64::from(MOST - count) / f64::from(count - first);
        let (window, left) = (format::duration(seen_for), format::duration(left));
        t!("collector.ready.delivery_left", window = window, left = left)
    }
}
