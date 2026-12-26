//! For how long nobody read an index, added up over the restarts of its counters. A server forgets the counters when it
//! restarts, and many restart more than once a week. So they alone rarely prove a week without reads.
use super::ReadInterval;
use culprit_check_kit::index_findings::unread_so_far;
use culprit_model::{
    Digest, Error, Result, UtcInstant,
    catalog::IndexStat,
    cause::CauseSubject,
    ledger::{Covered, EarlierPages, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    t,
};
use culprit_protocol::saved_scan::SavedIndexReads;
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when a value means something else than before, so that nobody compares the two.
const UNREAD: &str = "unread-1";
/// The largest ones. The others only have their own counters.
const MOST_INDEXES: usize = 100;
const MINUTES_PER_DAY: f64 = 1_440.0;

/// An index of a capture, with the ID that its engine gave it there.
pub struct SavedIndex<'a> {
    pub index: &'a mut IndexStat,
    pub id: &'a str,
}

/// Says since when the reads of each index are counted, how old it is at most and for how long nobody read it. The page
/// is for the next capture. Without `earlier` ones, there's no page, and only its own counters speak for an index.
pub fn count_unread(
    read: ReadInterval,
    reads: SavedIndexReads,
    mut indexes: Vec<SavedIndex<'_>>,
    earlier: Option<&EarlierPages>,
) -> Result<Option<HourPage>> {
    let now = &read.read_at;
    let starts = indexes.iter().filter_map(|one| instant(one.index.counters_since.as_deref()));
    let start = starts.min().unwrap_or_else(|| now.clone()).min(now.clone());
    let before = earlier.and_then(|earlier| Before::newest(earlier, &read, &start));
    // The largest come first, always in the same order.
    indexes.sort_by(|one, other| {
        let size = |one: &SavedIndex<'_>| one.index.size_bytes.unwrap_or(0.0);
        size(other).total_cmp(&size(one)).then_with(|| one.id.cmp(other.id))
    });

    let mut entries = BTreeMap::from([value(CauseSubject::Database, minutes(&start, now))]);
    for SavedIndex { index, id } in indexes {
        index.counters_since = index.reads.map(|_| start.as_str().to_owned());
        let created = instant(index.created_at_latest.as_deref());
        // One without a size is counted as well. A failed read of the sizes doesn't cost it its days.
        if earlier.is_some() && unread_so_far(index) != Some(false) {
            let own = created.as_ref().map_or(0.0, |created| minutes(created.max(&start), now));
            let subject = same_index(index, id)?;
            let known = before.as_ref().and_then(|before| {
                let known = before.unread(&subject)?;
                let is_same = before.same_counters
                    && (reads.new_index_has_new_id
                        || created.as_ref().is_some_and(|created| *created <= before.page.read_at));
                Some(if is_same { known + minutes(&before.page.read_at, now) } else { known })
            });
            let counted = known.map_or(own, |known| known.max(own));
            index.unread_days = Some(counted / MINUTES_PER_DAY);
            // The database itself is one of the entries.
            if entries.len() <= MOST_INDEXES && subject.is_valid() {
                entries.extend([value(subject, counted)]);
            }
        }
        // Nobody knows its age, so it can have come with this capture.
        index.created_at_latest.get_or_insert_with(|| now.as_str().to_owned());
    }
    earlier.map(|_| page(read, entries)).transpose()
}

/// What the newest capture until this one knew. If it's this one, because somebody analyzes it again, it knows the same.
struct Before<'a> {
    page: &'a HourPage,
    /// They have counted all the time between the two captures.
    same_counters: bool,
}

impl<'a> Before<'a> {
    fn newest(earlier: &'a EarlierPages, read: &ReadInterval, start: &UtcInstant) -> Option<Self> {
        let is_before = |page: &&HourPage| {
            page.scope == read.scope
                && page.source == read.source
                && page.epoch == UNREAD
                && page.read_at <= read.read_at
        };
        let page = earlier.hours.iter().filter(is_before).max_by(|one, other| one.read_at.cmp(&other.read_at))?;
        let mut before = Self { page, same_counters: false };
        // Counters that started over have a later start. Those of another server that took over can have an earlier one.
        // A server can round its times to another minute than before.
        before.same_counters = *start <= page.read_at
            && before.unread(&CauseSubject::Database).is_some_and(|had| minutes(start, &page.read_at) <= had + 1.0);
        Some(before)
    }

    fn unread(&self, subject: &CauseSubject) -> Option<f64> {
        self.page.entries.get(&key(subject.clone())).map(|value| value.size())
    }
}

/// The same subject in two captures is the same index: the same name, the same ID and the same definition.
fn same_index(index: &IndexStat, id: &str) -> Result<CauseSubject> {
    let definition = (id, &index.kind, &index.columns, &index.include, &index.filter, &index.opclasses);
    let same = Digest::json(&definition).map_err(|_| Error::internal(t!("collection.invalid_source")))?;
    let part = Some(format!("{} {:.12}", index.name, same.as_str()));
    Ok(CauseSubject::Object { schema: index.schema.clone(), name: index.table.clone(), part })
}

fn key(subject: CauseSubject) -> LedgerKey {
    LedgerKey { subject, by: None, measure: LedgerMeasure::UnreadMinutes }
}

fn value(subject: CauseSubject, minutes: f64) -> (LedgerKey, LedgerValue) {
    (key(subject), LedgerValue::Highest { value: minutes })
}

/// A day has one page, in its first hour, however often the indexes are read. Only the newest capture counts, so each one
/// takes the place of the one before it. An index that was read in between isn't in it any more.
fn page(read: ReadInterval, entries: BTreeMap<LedgerKey, LedgerValue>) -> Result<HourPage> {
    let (day, _) = UtcHour::containing(&read.read_at).in_day();
    Ok(HourPage {
        scope: read.scope,
        source: read.source,
        hour: UtcHour(day.0 * 24),
        epoch: UNREAD.into(),
        text_rules: None,
        read_at: read.read_at,
        input: read.input,
        covered: Covered::part(0, 1)?,
        skipped: false,
        measured: [LedgerMeasure::UnreadMinutes].into(),
        entries,
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    })
}

fn instant(text: Option<&str>) -> Option<UtcInstant> {
    UtcInstant::parse(text?).ok()
}

/// Whole minutes. None if `from` isn't the earlier one.
fn minutes(from: &UtcInstant, until: &UtcInstant) -> f64 {
    (until.datetime() - from.datetime()).num_minutes().max(0) as f64
}

#[cfg(test)]
mod tests;
