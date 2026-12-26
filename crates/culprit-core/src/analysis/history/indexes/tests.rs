use super::{MAX_BACKFILL, date_new_indexes, look_into_gaps};
use crate::{
    ChangeEvent, SnapshotDraft as Snapshot,
    analysis::{
        checks::indexes::unused_index,
        history::{DatedScan, EventHistory, OverviewScan, ScanHistory},
        history_diff::diff_in,
    },
};
use culprit_checks::history::{HistoryReader, HistoryWindow, trends::Counters};
use culprit_model::{
    Engine, LocalizedText, SourceState, coverage::sources, engine_access::EngineAccess, error::Result, period::epoch,
};
use std::cell::RefCell;

mod counted;

const INDEX: &str = "ix_probe";

/// Saved scans by how many hours ago they were taken, and which of them were read.
struct Saved {
    scans: Vec<DatedScan>,
    snapshots: Vec<Snapshot>,
    events: Option<Vec<ChangeEvent>>,
    unread_until: Option<String>,
    read: RefCell<Vec<String>>,
}

impl HistoryReader for Saved {
    fn counters(&self, _: HistoryWindow) -> Vec<Counters> {
        Vec::new()
    }
}

impl ScanHistory for Saved {
    fn scans(&self) -> &[DatedScan] {
        &self.scans
    }
    fn overview_scans(&self) -> Vec<OverviewScan> {
        Vec::new()
    }
    fn snapshot(&self, id: &str) -> Option<Snapshot> {
        self.read.borrow_mut().push(id.to_owned());
        self.snapshots.iter().find(|snapshot| snapshot.id == id).cloned()
    }
    fn operational(&self, _: &str) -> Option<Snapshot> {
        None
    }
    fn events(&self, _: &Snapshot, _: f64, _: f64) -> Result<EventHistory> {
        Ok(EventHistory {
            events: self.events.clone().unwrap_or_default(),
            inputs: Vec::new(),
            unread_until: self.unread_until.clone(),
        })
    }
    fn index_events(&self, current: &Snapshot, start: f64, end: f64) -> Result<Option<EventHistory>> {
        self.events.as_ref().map(|_| self.events(current, start, end)).transpose()
    }
}

fn hours_ago(hours: i64) -> String {
    let now = culprit_model::parse_utc_instant("2026-10-31T12:00:00Z").unwrap();
    (now - chrono::Duration::hours(hours)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn postgres() -> Engine {
    culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap()
}

/// An index without a read that costs enough to be offered for removal, on counters of 40 days.
fn unread_index() -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.server.started_at = Some(hours_ago(40 * 24));
    snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(40.0 * 24.0);
    snapshot.foreign_keys.clear();
    let mut index = snapshot.indexes.iter().find(|index| !index.is_primary_key && !index.is_unique).unwrap().clone();
    (index.counters_since, index.created_at_latest) = (None, None);
    let mut read = index.clone();
    (read.name, read.columns, read.reads) = ("ix_read".into(), vec!["other".into()], Some(5_000.0));
    (index.name, index.columns, index.reads) = (INDEX.into(), vec!["probe".into()], Some(0.0));
    index.size_bytes = Some(16.0 * 1024.0 * 1024.0);
    snapshot.indexes = vec![read, index];
    snapshot
}

/// Scans in a row, each compared with the one before as a scan does it. The last one is the current scan.
fn scanned(
    scans: impl IntoIterator<Item = (i64, bool)>,
    before: impl Fn(i64, &mut Snapshot),
) -> (Saved, Snapshot, Vec<ChangeEvent>) {
    let (mut snapshots, mut events) = (Vec::<Snapshot>::new(), Vec::new());
    let mut newest = Vec::new();
    for (hours, listed) in scans.into_iter().chain([(0, true)]) {
        let mut snapshot = unread_index();
        (snapshot.id, snapshot.taken_at) = (hours.to_string(), hours_ago(hours));
        before(hours, &mut snapshot);
        if !listed {
            unread(sources::INDEXES, &mut snapshot);
        }
        events.append(&mut newest);
        newest = diff_in(snapshots.last(), &snapshot, Vec::new(), EngineAccess::admitted(postgres()));
        snapshots.push(snapshot);
    }
    let current = snapshots.pop().unwrap();
    let scans =
        snapshots.iter().map(|scan| DatedScan { id: scan.id.clone(), at: epoch(&scan.taken_at).unwrap() }).collect();
    (Saved { scans, snapshots, events: Some(events), unread_until: None, read: RefCell::default() }, current, newest)
}

/// The read of this list failed.
fn unread(list: &str, snapshot: &mut Snapshot) {
    match list {
        sources::TABLES => snapshot.tables.clear(),
        _ => snapshot.indexes.clear(),
    }
    let source = snapshot.sources.iter_mut().find(|source| source.source == list).unwrap();
    (source.state, source.reason) = (SourceState::Unavailable, Some(LocalizedText::engine("timed out")));
}

/// Not there until 30 hours ago.
fn created(hours: i64, snapshot: &mut Snapshot) {
    if hours > 30 {
        snapshot.indexes.retain(|index| index.name != INDEX);
    }
}

fn offered_for_removal(snapshot: &Snapshot) -> bool {
    unused_index(snapshot).iter().filter_map(|finding| finding.fix.as_ref()).any(|fix| {
        crate::test_support::granted_fix(snapshot, fix)
            .is_some_and(|sql| sql.contains("DROP INDEX") && sql.contains(INDEX))
    })
}

fn dates(snapshot: &Snapshot) -> Vec<Option<&str>> {
    snapshot.indexes.iter().map(|index| index.created_at_latest.as_deref()).collect()
}

/// Yesterday's index has no reads yet, and nothing but the scans can tell that it's new. The other index is only as
/// old as the newest gap that the allowed reads don't settle.
#[test]
fn an_index_that_came_while_no_list_was_read_is_not_offered_for_removal() {
    let many: Vec<_> = (2..22).rev().flat_map(|day| [(day * 24, true), (day * 24 - 12, false)]).collect();
    let long: Vec<_> = [(500, true)].into_iter().chain((460..500).rev().map(|hours| (hours, false))).collect();
    let never = vec![(500, false)];
    // Two reads settle a short gap.
    let settled = MAX_BACKFILL as i64 / 2;
    for (scans, other) in [(many, 24 * (settled + 1)), (long, 24), (never, 24)] {
        let (mut saved, mut current, changes) = scanned(scans.into_iter().chain([(24, true)]), created);
        date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
        assert!(!offered_for_removal(&current), "{:?}", dates(&current));
        assert_eq!(dates(&current), [Some(hours_ago(other).as_str()), Some(hours_ago(24).as_str())]);

        saved.events = Some(Vec::new());
        date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
        assert!(offered_for_removal(&current), "the gaps are the only sign that it may be new");
    }
}

/// A comparison without the list of tables stops before their indexes, and tells a new table without them.
#[test]
fn an_index_is_new_when_it_or_its_table_came_while_a_list_was_missing() {
    let lists: [&[&str]; 3] = [&[sources::INDEXES], &[sources::TABLES], &[sources::TABLES, sources::INDEXES]];
    for (missing, with_table) in lists.into_iter().flat_map(|missing| [(missing, false), (missing, true)]) {
        let (saved, mut current, changes) = scanned([(500, true), (36, true), (24, true)], |hours, snapshot| {
            created(hours, snapshot);
            let (schema, table) = (snapshot.indexes[0].schema.clone(), snapshot.indexes[0].table.clone());
            if with_table && hours > 30 {
                snapshot.tables.retain(|row| (&row.schema, &row.name) != (&schema, &table));
                snapshot.indexes.clear();
            }
            for list in missing.iter().filter(|_| hours == 36) {
                unread(list, snapshot);
            }
        });
        date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
        assert!(!offered_for_removal(&current), "{missing:?} {with_table}");
        let expected = [with_table.then(|| hours_ago(24)), Some(hours_ago(24))];
        assert_eq!(dates(&current), expected.each_ref().map(|at| at.as_deref()), "{missing:?} {with_table}");
    }
}

#[test]
fn an_index_may_be_new_when_the_timeline_cannot_be_read() {
    let (mut saved, mut current, changes) = scanned([(24, true)], |_, _| {});
    saved.events = None;
    date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
    assert!(!offered_for_removal(&current));
    assert_eq!(dates(&current), [Some(hours_ago(0).as_str()); 2]);
}

/// Nobody opened the scan of 48 hours ago, so what came before it can be missing from the timeline.
#[test]
fn an_index_may_be_as_new_as_the_newest_scan_that_was_not_opened() {
    let (mut saved, mut current, changes) = scanned([(500, true), (48, true), (24, true)], |_, _| {});
    date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
    assert!(offered_for_removal(&current));
    saved.unread_until = Some(hours_ago(48));
    date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
    assert!(!offered_for_removal(&current));
    assert_eq!(dates(&current), [Some(hours_ago(48).as_str()); 2]);

    // A gap that nothing settles can be newer than the scan that wasn't opened.
    let (mut saved, mut current, changes) = scanned([(500, false), (24, true)], |_, _| {});
    saved.unread_until = Some(hours_ago(48));
    date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
    assert_eq!(dates(&current), [Some(hours_ago(24).as_str()); 2]);
}

/// The index was read until its counters started over, which only the lists on both sides of the gap show.
#[test]
fn counters_that_started_over_in_a_gap_count_from_its_end() {
    let (saved, mut current, changes) = scanned([(500, true), (36, false), (24, true)], |hours, snapshot| {
        if hours > 30 {
            snapshot.indexes[1].reads = Some(1_000.0);
        }
    });
    date_new_indexes(&saved, &mut current, &changes, postgres()).unwrap();
    assert!(!offered_for_removal(&current));
    assert_eq!(current.indexes[1].counters_since, Some(hours_ago(24)));
}

#[test]
fn the_newest_gap_is_looked_into_first_and_no_scan_is_read_twice() {
    let scans = [(240, true), (230, false), (220, false), (210, true), (100, false), (90, true)];
    let (saved, current, changes) = scanned(scans, created);
    let events: Vec<_> = saved.events.iter().flatten().chain(&changes).collect();
    let gaps = look_into_gaps(&saved, &current, events.into_iter(), postgres(), &mut Vec::new());
    assert_eq!(*saved.read.borrow(), ["100", "210", "220", "230", "240"]);
    assert_eq!(gaps.unlisted_until, None);
    let ends: Vec<_> = gaps.changes.iter().map(|event| event.at.clone()).collect();
    assert_eq!(ends, [hours_ago(90), hours_ago(210)]);
}
