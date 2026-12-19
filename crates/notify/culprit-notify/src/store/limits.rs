use super::{
    DeduplicationState, MAX_TRACKED_KEYS, ResourceHistory, TrackedEpisode, TrackedFinding, journal::State, record_count,
};
use crate::{
    AlertCategory, AlertTransition, SanitizedAlertEvent,
    evaluator::{availability_dedup_key, finding_dedup_key, parse_utc, regression_dedup_key},
};
use chrono::{DateTime, Utc};
use culprit_model::{Error, Result, format, t};
use std::collections::{BTreeMap, BTreeSet};

fn history_limit() -> Error {
    Error::invalid(t!("notify.store.history_limit", limit = format::digits(MAX_TRACKED_KEYS.to_string())))
}

impl<Event> State<Event> {
    fn history_counts(&self) -> [usize; 5] {
        [
            self.episodes.len(),
            record_count(&self.findings),
            record_count(&self.regressions),
            self.availability.len(),
            self.assessed_until.len(),
        ]
    }

    pub(super) fn check_capacity(&self) -> Result<()> {
        if self.history_counts().into_iter().any(|count| count > MAX_TRACKED_KEYS) {
            return Err(history_limit());
        }
        Ok(())
    }
}

impl TrackedEpisode {
    pub(crate) fn retention_time(&self) -> Result<DateTime<Utc>> {
        parse_utc(&self.updated_at).or_else(|_| parse_utc(&self.first_observed_at))
    }
}

impl TrackedFinding {
    pub(crate) fn retention_time(&self) -> Result<Option<DateTime<Utc>>> {
        if self.last_window_until.is_empty() && self.consecutive_windows == 0 {
            return Ok(None);
        }
        parse_utc(&self.last_window_until).map(Some)
    }
}

// A destination that already has a recovery (delivered or queued) needs no further history for that opening.
fn open_keys<'a>(ordered: impl DoubleEndedIterator<Item = (&'a str, &'a str, AlertTransition)>) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::new();
    ordered
        .rev()
        .filter_map(|(route, key, transition)| {
            (seen.insert((route, key)) && !transition.is_resolution()).then_some(key)
        })
        .collect()
}

impl DeduplicationState {
    /// Remember even unrouted recoveries before older triggers can be retried or acknowledged.
    pub(crate) fn mark_closed_openings<'a>(&mut self, events: &'a [SanitizedAlertEvent]) -> BTreeMap<&'a str, usize> {
        let last_recovery: BTreeMap<_, _> = events
            .iter()
            .enumerate()
            .filter(|(_, event)| event.transition.is_resolution())
            .map(|(index, event)| (event.dedup_key.as_str(), index))
            .collect();
        if !last_recovery.is_empty() {
            for item in &mut self.pending_deliveries {
                if item.event.opens_tracked_lifecycle() && last_recovery.contains_key(item.event.dedup_key.as_str()) {
                    item.opening_ended = true;
                }
            }
        }
        last_recovery
    }

    pub(crate) fn record_delivered(&mut self, delivered: &BTreeMap<AlertCategory, BTreeSet<String>>) {
        if let Some(opened) = delivered.get(&AlertCategory::Incident) {
            for (identity, record) in &mut self.episodes {
                record.delivered |= record.status == super::EpisodeAlertStatus::Triggered
                    && opened.contains(identity.dedup_key().as_str());
            }
        }
        if let Some(opened) = delivered.get(&AlertCategory::HighFinding) {
            for (resource, records) in &mut self.findings {
                for (id, record) in records {
                    record.delivered |= record.alerted && opened.contains(finding_dedup_key(resource, id).as_str());
                }
            }
        }
        if let Some(opened) = delivered.get(&AlertCategory::EvidenceAvailability) {
            for (resource, record) in &mut self.availability {
                record.delivered |= record.degraded && opened.contains(availability_dedup_key(resource).as_str());
            }
        }
    }

    /// Protect history needed by a queued delivery or by an open alert whose trigger reached a destination.
    pub fn enforce_bounds(&mut self) -> Result<()> {
        self.retain_delivery_history(&[])
    }

    pub(crate) fn retain_delivery_history(&mut self, emitted: &[SanitizedAlertEvent]) -> Result<()> {
        let counts = self.history_counts();
        if counts.into_iter().all(|count| count <= MAX_TRACKED_KEYS) {
            return Ok(());
        }
        let [episodes, findings, regressions, availability, assessments] = counts;
        let pending = self.pending_deliveries.iter().filter(|d| !d.opening_ended).map(|d| (d.route.as_str(), &d.event));
        // A standalone evaluator hands every emitted event to its caller, independently of configured routes.
        let returned = emitted.iter().map(|event| ("", event));
        let queued = open_keys(
            pending.chain(returned).map(|(route, event)| (route, event.dedup_key.as_str(), event.transition)),
        );
        let pending = |key: &dyn Fn() -> String| !queued.is_empty() && queued.contains(key().as_str());
        let episodes = Evictions::plan(
            episodes,
            self.episodes.iter().map(|(id, record)| {
                let protected = record.delivered || pending(&|| id.dedup_key());
                (protected, record.retention_time().map(Some))
            }),
        )?;
        let findings = Evictions::plan(
            findings,
            scoped_records(&self.findings).map(|(resource, id, record)| {
                let protected = record.delivered || pending(&|| finding_dedup_key(resource, id));
                (protected, record.retention_time())
            }),
        )?;
        let regressions = Evictions::plan(
            regressions,
            scoped_records(&self.regressions).map(|(resource, id, stamp)| {
                (pending(&|| regression_dedup_key(resource, id)), parse_utc(stamp).map(Some))
            }),
        )?;
        let availability = Evictions::plan(
            availability,
            self.availability.iter().map(|(resource, record)| {
                let protected = record.delivered || pending(&|| availability_dedup_key(resource));
                (protected, Ok(parse_utc(&record.updated_at).ok()))
            }),
        )?;

        let assessments =
            Evictions::plan(assessments, self.assessed_until.values().map(|time| (false, Ok(Some(*time)))))?;

        episodes.apply(&mut self.episodes);
        findings.apply_scoped(&mut self.findings);
        regressions.apply_scoped(&mut self.regressions);
        availability.apply(&mut self.availability);
        assessments.apply(&mut self.assessed_until);
        Ok(())
    }
}

fn scoped_records<T>(history: &ResourceHistory<T>) -> impl Iterator<Item = (&str, &str, &T)> {
    history.iter().flat_map(|(resource, records)| {
        records.iter().map(move |(id, record)| (resource.as_str(), id.as_str(), record))
    })
}

/// Both passes visit the ordered maps in full identity order. The position breaks ties between equal instants
/// without copying potentially long resource IDs for every record. An unseen window precedes a recorded instant.
struct Evictions {
    positions: BTreeSet<usize>,
    next: usize,
}

impl Evictions {
    fn plan(count: usize, records: impl Iterator<Item = (bool, Result<Option<DateTime<Utc>>>)>) -> Result<Self> {
        let excess = count.saturating_sub(MAX_TRACKED_KEYS);
        let mut positions = BTreeSet::new();
        if excess > 0 {
            let mut candidates = Vec::new();
            for (position, (protected, stamp)) in records.enumerate() {
                let instant = stamp?;
                if !protected {
                    candidates.push((instant, position));
                }
            }
            if candidates.len() < excess {
                return Err(history_limit());
            }
            candidates.select_nth_unstable(excess - 1);
            positions.extend(candidates.into_iter().take(excess).map(|(_, position)| position));
        }
        Ok(Self { positions, next: 0 })
    }

    fn apply<K: Ord, T>(mut self, map: &mut BTreeMap<K, T>) {
        self.retain_records(map);
    }

    fn apply_scoped<T>(mut self, history: &mut ResourceHistory<T>) {
        if !self.positions.is_empty() {
            history.retain(|_, records| {
                self.retain_records(records);
                !records.is_empty()
            });
        }
    }

    fn retain_records<K: Ord, T>(&mut self, map: &mut BTreeMap<K, T>) {
        if !self.positions.is_empty() {
            map.retain(|_, _| {
                let keep = !self.positions.remove(&self.next);
                self.next += 1;
                keep
            });
        }
    }
}
