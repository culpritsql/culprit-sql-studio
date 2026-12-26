//! What is seen again in the hours of a day. How often is more than chance, each check says for itself.
use super::{HoursBefore, ReadInterval, take};
use culprit_model::{
    UtcInstant,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, SeenEvents, UtcHour},
};
use std::collections::{BTreeMap, BTreeSet};

/// The hour of the last look and those before it.
pub(super) const HOURS: u16 = 24;

pub(super) fn hours_until(at: &UtcInstant) -> HoursBefore {
    HoursBefore { before: UtcHour(UtcHour::containing(at).0 + 1), hours: HOURS }
}

/// Where and when sessions waited for each other or for the same thing.
pub(super) struct SeenIn<'a> {
    pub scope: &'a str,
    pub hour: UtcHour,
    /// The seconds of the hour that were looked at.
    pub covered: Covered,
    /// Names what the numbers mean, so that nobody compares them with others.
    pub epoch: String,
}

pub(super) fn page(
    read: &ReadInterval,
    seen: SeenIn<'_>,
    entries: BTreeMap<LedgerKey, LedgerValue>,
    events: SeenEvents,
) -> HourPage {
    HourPage {
        scope: seen.scope.to_owned(),
        source: read.source.clone(),
        hour: seen.hour,
        epoch: seen.epoch,
        text_rules: None,
        read_at: read.read_at.clone(),
        input: read.input.clone(),
        covered: seen.covered,
        skipped: false,
        measured: [LedgerMeasure::WaitingAtOnce].into(),
        entries,
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events,
    }
}

/// The saved pages that can be compared with this one, and what it adds to them.
pub(super) fn with_saved(page: &HourPage, saved: &[HourPage]) -> Vec<HourPage> {
    let is_comparable = |known: &&HourPage| known.scope == page.scope && known.epoch == page.epoch;
    let mut all: Vec<_> = saved.iter().filter(is_comparable).cloned().collect();
    match all.iter_mut().find(|known| known.hour == page.hour && known.source == page.source) {
        Some(known) => {
            take(known, page.clone());
        }
        None => all.push(page.clone()),
    }
    all
}
