//! For how long nobody read an index, added up over the restarts of its counters. A server forgets the counters when it
//! restarts, and many restart more than once a week. So they alone rarely prove a week without reads.
//!
//! Where each member of a cluster counts for itself, a capture has the counts of one. The others are known from the captures
//! that they answered, and nobody read an index only if none of them did.
//!
//! Some servers don't say how old an index is either. Then the first capture that has it does.
//!
//! Others say only when its table changed, which a rebuild does as well, and a new index can have the number of an old one.
//! Then its counters tell them apart. They started before the last capture if they have a time from before it, or if they
//! counted more writes than the whole table had since. Without such a proof, somebody can have read the index before it was
//! made again, so its days start anew.
use super::ReadInterval;
use culprit_check_kit::index_findings::{justified_by_reads, unread_so_far};
use culprit_model::{
    Digest, Error, Result, UtcInstant,
    catalog::IndexStat,
    cause::CauseSubject,
    coverage::OtherMember,
    ledger::{Covered, EarlierPages, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    t,
};
use culprit_protocol::saved_scan::SavedIndexReads;
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when a value means something else than before, so that nobody compares the two.
const UNREAD: &str = "unread-1";
/// The largest unread ones, and as many others whose reads or whose age the next captures need. The rest only have their
/// own counters.
const MOST_INDEXES: usize = 100;
/// An address can lead to another member each time, so a read can miss one for days.
const DAYS_TO_MEET_ALL: f64 = 7.0;
const MINUTES_PER_DAY: f64 = 1_440.0;

/// An index of a capture, with the ID that its engine gave it there.
pub struct SavedIndex<'a> {
    pub index: &'a mut IndexStat,
    pub id: &'a str,
}

pub struct CountedReads<'a> {
    /// For the next capture.
    pub page: Option<HourPage>,
    /// The members that no capture asked for so long that nobody knows what they counted. Then nothing is known about the
    /// reads of the whole cluster.
    pub unknown: Vec<&'a OtherMember>,
}

/// Says since when the reads of each index are counted, how old it is at most and for how long nobody read it. Without
/// `earlier` pages, there's none for the next capture, and only its own counters speak for an index. `others` are the other
/// members of a cluster in which each one counts for itself.
pub fn count_unread<'a>(
    read: ReadInterval,
    reads: SavedIndexReads,
    mut indexes: Vec<SavedIndex<'_>>,
    others: Option<&'a [OtherMember]>,
    earlier: Option<&EarlierPages>,
) -> Result<CountedReads<'a>> {
    let now = &read.read_at;
    let (elsewhere, unknown) = Elsewhere::newest(others, earlier, &read);
    let starts = indexes.iter().filter_map(|one| instant(one.index.counters_since.as_deref()));
    let start = starts.min().unwrap_or_else(|| now.clone()).min(now.clone());
    let before = earlier.and_then(|earlier| Before::newest(earlier, &read, &start));
    let first_seen = earlier.map(|earlier| first_seen(earlier, &read, others.is_some())).unwrap_or_default();
    // The largest come first, always in the same order.
    indexes.sort_by(|one, other| {
        let size = |one: &SavedIndex<'_>| one.index.size_bytes.unwrap_or(0.0);
        size(other).total_cmp(&size(one)).then_with(|| one.id.cmp(other.id))
    });

    let tables = if reads.new_index_has_new_id { BTreeMap::new() } else { tables(&indexes)? };
    // The number of reads says something only about the time that all of them counted.
    let since =
        elsewhere.iter().map(|member| &member.start).chain([&start]).max().unwrap_or(&start).as_str().to_owned();
    let mut entries = BTreeMap::from([value(CauseSubject::Database, minutes(&start, now))]);
    let (mut counts, mut written) = (BTreeMap::new(), BTreeMap::new());
    for SavedIndex { index, id } in indexes {
        let counted_since = instant(index.counters_since.as_deref());
        index.counters_since = index.reads.map(|_| since.clone());
        let created = instant(index.created_at_latest.as_deref());
        let subject = same_index(index, id)?;
        let mut is_listed = false;
        // One without a size is counted as well. A failed read of the sizes doesn't cost it its days.
        if earlier.is_some() && unread_so_far(index, false) != Some(false) {
            let own = created.as_ref().map_or(0.0, |created| minutes(created.max(&start), now));
            let known = before.as_ref().and_then(|before| {
                let known = before.unread(&subject)?;
                let at = &before.page.read_at;
                let is_same = reads.new_index_has_new_id
                    || created.as_ref().is_none_or(|created| created <= at)
                    || counted_since.as_ref().is_some_and(|since| since <= at)
                    || index.writes > Some(tables.get(&table_of(index))?.written_since(before)?);
                is_same.then(|| known + if before.same_counters { minutes(at, now) } else { 0.0 })
            });
            let counted = known.map_or(own, |known| known.max(own));
            // The captures that had it before the last change of its table say more about its age than that change.
            if let Some(known_since) = self::before(now, counted).filter(|known| Some(known) < created.as_ref()) {
                index.created_at_latest = Some(known_since.as_str().to_owned());
            }
            let everywhere = || unread_everywhere(now, counted, &subject, &elsewhere) / MINUTES_PER_DAY;
            index.unread_days = unknown.is_empty().then(everywhere);
            // The database itself is one of the entries.
            if entries.len() <= MOST_INDEXES && subject.is_valid() {
                entries.extend([value(subject.clone(), counted)]);
                written.extend(tables.get(&table_of(index)).map(Table::entry));
                is_listed = true;
            }
        }
        let own = index.reads;
        if others.is_some() {
            let everywhere = |own| elsewhere.iter().try_fold(own, |sum, member| Some(sum + member.reads(&subject)?));
            index.reads = own.filter(|_| unknown.is_empty()).and_then(everywhere);
        }
        // Without an age, it can have come with this capture. Then its reads say nothing about the time before it, nor do
        // those of an index that another member didn't list.
        let age_is_known = created.is_some() || (reads.new_index_has_new_id && first_seen.contains_key(&subject));
        if !age_is_known || index.reads.is_none() {
            index.counters_since = own.map(|_| now.as_str().to_owned());
        }
        if created.is_none() {
            let first = first_seen.get(&subject).filter(|_| age_is_known).copied();
            index.created_at_latest = Some(first.unwrap_or(now).as_str().to_owned());
        }
        // The page says already of the listed ones that nobody read them.
        let is_needed = others.is_some() || (created.is_none() && justified_by_reads(index));
        if let Some(own) = own.filter(|_| is_needed && !is_listed && counts.len() < MOST_INDEXES && subject.is_valid())
        {
            counts.insert(reads_of(subject), LedgerValue::Highest { value: own });
        }
    }
    let mut measured = BTreeSet::from([LedgerMeasure::UnreadMinutes]);
    if others.is_some() || !counts.is_empty() {
        measured.insert(LedgerMeasure::IndexReads);
    }
    if !written.is_empty() {
        measured.insert(LedgerMeasure::IndexWrites);
    }
    entries.extend(counts);
    entries.extend(written);
    Ok(CountedReads { page: earlier.map(|_| page(read, measured, entries)).transpose()?, unknown })
}

/// When a capture had each index first, whichever member of a cluster answered.
fn first_seen<'a>(
    earlier: &'a EarlierPages,
    read: &ReadInterval,
    is_cluster: bool,
) -> BTreeMap<&'a CauseSubject, &'a UtcInstant> {
    let is_about_it = |page: &&HourPage| {
        let of_a_member = is_cluster && page.measured.contains(&LedgerMeasure::IndexReads);
        (page.source == read.source || of_a_member) && is_before(page, read)
    };
    let mut first = BTreeMap::new();
    for page in earlier.hours.iter().filter(is_about_it) {
        for key in page.entries.keys() {
            let seen = first.entry(&key.subject).or_insert(&page.read_at);
            *seen = (*seen).min(&page.read_at);
        }
    }
    first
}

/// What another member counted, when it answered last.
struct Elsewhere<'a> {
    page: &'a HourPage,
    start: UtcInstant,
}

impl<'a> Elsewhere<'a> {
    /// The other members that answered lately, also one that has left the cluster since. It could still need an index then.
    /// With them come the listed members that didn't answer.
    fn newest<'m>(
        others: Option<&'m [OtherMember]>,
        earlier: Option<&'a EarlierPages>,
        read: &ReadInterval,
    ) -> (Vec<Self>, Vec<&'m OtherMember>) {
        let Some(others) = others else { return Default::default() };
        let is_recent = |page: &&HourPage| {
            page.source != read.source
                && page.measured.contains(&LedgerMeasure::IndexReads)
                && is_before(page, read)
                && minutes(&page.read_at, &read.read_at) <= DAYS_TO_MEET_ALL * MINUTES_PER_DAY
        };
        let mut newest = BTreeMap::<&str, Self>::new();
        for page in earlier.iter().flat_map(|earlier| &earlier.hours).filter(is_recent) {
            let counted = page.entries.get(&key(CauseSubject::Database)).map(|value| value.size());
            let start = counted.and_then(|counted| before(&page.read_at, counted));
            let known = newest.get(page.source.as_str()).map(|known| &known.page.read_at);
            if known.is_none_or(|known| *known < page.read_at)
                && let Some(start) = start
            {
                newest.insert(&page.source, Self { page, start });
            }
        }
        let unknown = others.iter().filter(|member| !newest.contains_key(member.source.as_str())).collect();
        (newest.into_values().collect(), unknown)
    }

    fn unread(&self, subject: &CauseSubject) -> Option<f64> {
        self.page.entries.get(&key(subject.clone())).map(|value| value.size())
    }

    /// None for one that its page left out, or that it didn't have yet.
    fn reads(&self, subject: &CauseSubject) -> Option<f64> {
        let counted = self.page.entries.get(&reads_of(subject.clone())).map(|value| value.size());
        counted.or_else(|| self.unread(subject).map(|_| 0.0))
    }
}

/// For how many minutes nobody read it on any member, in the time that all of them counted. `counted` is what this one says.
fn unread_everywhere(now: &UtcInstant, counted: f64, subject: &CauseSubject, elsewhere: &[Elsewhere<'_>]) -> f64 {
    let others = elsewhere.iter().map(|member| (&member.page.read_at, member.unread(subject).unwrap_or(0.0)));
    let all: Vec<_> = others.chain([(now, counted)]).collect();
    let from = all.iter().map(|(until, unread)| before(until, *unread)).max().flatten();
    let until = all.iter().map(|(until, _)| *until).min();
    from.zip(until).map_or(0.0, |(from, until)| minutes(&from, until))
}

fn before(at: &UtcInstant, minutes: f64) -> Option<UtcInstant> {
    UtcInstant::from_millis(at.millis() - (minutes * 60_000.0) as i64).ok()
}

fn is_before(page: &HourPage, read: &ReadInterval) -> bool {
    page.scope == read.scope && page.epoch == UNREAD && page.read_at <= read.read_at
}

/// What the newest capture until this one knew. If it's this one, because somebody analyzes it again, it knows the same.
struct Before<'a> {
    page: &'a HourPage,
    /// They have counted all the time between the two captures.
    same_counters: bool,
}

impl<'a> Before<'a> {
    fn newest(earlier: &'a EarlierPages, read: &ReadInterval, start: &UtcInstant) -> Option<Self> {
        let own = earlier.hours.iter().filter(|page| page.source == read.source && is_before(page, read));
        let page = own.max_by(|one, other| one.read_at.cmp(&other.read_at))?;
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

/// What the clustered index of a table counted. Every write to the table changes it, and only some change another index.
struct Table {
    clustered: LedgerKey,
    writes: f64,
}

/// The schema and the name.
fn table_of(index: &IndexStat) -> (String, String) {
    (index.schema.clone(), index.table.clone())
}

/// The tables with a clustered index that counts.
fn tables(indexes: &[SavedIndex<'_>]) -> Result<BTreeMap<(String, String), Table>> {
    let clustered = indexes.iter().filter(|one| one.index.is_clustered);
    let counting = clustered.filter_map(|one| Some((one, one.index.writes.filter(|writes| *writes > 0.0)?)));
    counting
        .map(|(SavedIndex { index, id }, writes)| {
            let clustered = LedgerKey { measure: LedgerMeasure::IndexWrites, ..key(same_index(index, id)?) };
            Ok((table_of(index), Table { clustered, writes }))
        })
        .collect()
}

impl Table {
    /// The writes since that capture. None if the count can have started over since, or if the capture doesn't have it.
    fn written_since(&self, before: &Before<'_>) -> Option<f64> {
        let counted = before.page.entries.get(&self.clustered)?.size();
        (before.same_counters && counted < self.writes).then_some(self.writes - counted)
    }

    fn entry(&self) -> (LedgerKey, LedgerValue) {
        (self.clustered.clone(), LedgerValue::Highest { value: self.writes })
    }
}

fn key(subject: CauseSubject) -> LedgerKey {
    LedgerKey { subject, by: None, measure: LedgerMeasure::UnreadMinutes }
}

fn reads_of(subject: CauseSubject) -> LedgerKey {
    LedgerKey { subject, by: None, measure: LedgerMeasure::IndexReads }
}

fn value(subject: CauseSubject, minutes: f64) -> (LedgerKey, LedgerValue) {
    (key(subject), LedgerValue::Highest { value: minutes })
}

/// A day has one page, in its first hour, however often the indexes are read. Only the newest capture counts, so each one
/// takes the place of the one before it. An index that was read in between isn't in it any more.
fn page(
    read: ReadInterval,
    measured: BTreeSet<LedgerMeasure>,
    entries: BTreeMap<LedgerKey, LedgerValue>,
) -> Result<HourPage> {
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
        measured,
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
