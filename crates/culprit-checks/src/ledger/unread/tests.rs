//! How the time without reads adds up over the restarts of a server, and what it starts over for.
use super::*;
use crate::ledger::{Taken, take};
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::catalog::IndexUsageScope;
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

/// An engine that gives a new index the free number of another one.
const REUSES_IDS: SavedIndexReads =
    SavedIndexReads { scope: IndexUsageScope::ConnectedMember, new_index_has_new_id: false };
const NEW_IDS: SavedIndexReads = SavedIndexReads { new_index_has_new_id: true, ..REUSES_IDS };

/// Noon on a day of March.
fn noon(day: u32) -> String {
    format!("2026-03-{day:02}T12:00:00Z")
}

fn read(at: &str) -> ReadInterval {
    ReadInterval {
        scope: "database".into(),
        source: "indexes".into(),
        query_ids: QueryIdGeneration::InTarget,
        recording: IntervalRecording::Throughout,
        read_at: UtcInstant::parse(at).unwrap(),
        input: Digest::json(&at).unwrap(),
    }
}

/// An index of 1 MB that nobody read since the counters started. It is older than all of this.
fn unread(name: &str, counted_since: &str) -> IndexStat {
    let scan = ScanFixture::healthy().index("orders", name, &["day"], |index| {
        (index.reads, index.size_bytes) = (Some(0.0), Some(1_048_576.0));
        index.counters_since = Some(counted_since.into());
        index.created_at_latest = Some("2025-01-01T00:00:00Z".into());
    });
    scan.admit().base().fields().indexes[0].clone()
}

/// The captures of one database, one after the other.
struct Captures {
    reads: SavedIndexReads,
    kept: EarlierPages,
}

impl Captures {
    fn new(reads: SavedIndexReads) -> Self {
        Self { reads, kept: EarlierPages::default() }
    }

    /// Each index gets its name as its ID.
    fn read(&mut self, at: &str, mut indexes: Vec<IndexStat>) -> Vec<Option<f64>> {
        let names: Vec<_> = indexes.iter().map(|index| index.name.clone()).collect();
        let saved = indexes.iter_mut().zip(&names).map(|(index, id)| SavedIndex { index, id }).collect();
        let page = count_unread(read(at), self.reads, saved, Some(&self.kept)).unwrap().expect("somebody keeps it");
        match self.kept.hours.iter_mut().find(|kept| kept.hour == page.hour) {
            Some(kept) => assert_eq!(take(kept, page), Taken::Replaced),
            None => self.kept.hours.push(page),
        }
        indexes.iter().map(|index| index.unread_days).collect()
    }

    /// The days of the only index.
    fn days(&mut self, at: &str, index: IndexStat) -> f64 {
        let [Some(days)] = self.read(at, vec![index])[..] else { panic!("one unread index") };
        days
    }
}

#[test]
fn the_days_add_up_over_restarts_and_the_time_around_a_restart_is_left_out() {
    let mut captures = Captures::new(REUSES_IDS);
    let before = "2026-03-01T00:00:00Z";
    assert_eq!(captures.days(&noon(3), unread("ix", before)), 2.5, "what the counters say themselves");
    assert_eq!(captures.days(&noon(5), unread("ix", before)), 4.5);
    // Nobody knows who read it between the capture on the 5th and the restart on the 6th.
    let restart = "2026-03-06T00:00:00Z";
    assert_eq!(captures.days(&noon(7), unread("ix", restart)), 4.5);
    assert_eq!(captures.days(&noon(8), unread("ix", restart)), 5.5);
    assert_eq!(captures.days(&noon(11), unread("ix", restart)), 8.5);
    // A long life of the counters needs no sum.
    assert_eq!(captures.days(&noon(20), unread("ix", restart)), 17.5);
    assert_eq!(captures.days(&noon(21), unread("ix", "2026-03-01T00:00:00Z")), 20.5);
}

/// One failed read of the sizes doesn't cost it the week.
#[test]
fn a_capture_without_the_sizes_keeps_the_days() {
    let mut captures = Captures::new(REUSES_IDS);
    captures.days(&noon(5), unread("ix", "2026-03-01T00:00:00Z"));
    let restart = "2026-03-06T00:00:00Z";
    let unsized_index = IndexStat { size_bytes: None, ..unread("ix", restart) };
    assert_eq!(captures.days(&noon(7), unsized_index), 4.5);
    assert_eq!(captures.days(&noon(8), unread("ix", restart)), 5.5);
}

/// It didn't take part in what the counters of the other one saw.
#[test]
fn another_server_that_took_over_continues_nothing() {
    let mut captures = Captures::new(REUSES_IDS);
    captures.days(&noon(9), unread("ix", "2026-03-01T00:00:00Z"));
    let other = unread("ix", "2026-02-27T00:00:00Z");
    assert_eq!(captures.days(&noon(10), IndexStat { created_at_latest: None, ..other }), 8.5);
}

#[test]
fn an_index_that_was_read_or_created_again_starts_anew() {
    let start = "2026-03-01T00:00:00Z";
    let recreated = |index: IndexStat| IndexStat { created_at_latest: Some("2026-03-09T12:00:00Z".into()), ..index };
    type Change = fn(IndexStat) -> IndexStat;
    let changes: [(&str, Change); 4] = [
        ("columns", |index| IndexStat { columns: vec!["month".into()], ..index }),
        ("filter", |index| IndexStat { filter: Some("open".into()), ..index }),
        ("kind", |index| IndexStat { kind: "other".into(), ..index }),
        ("name", |index| IndexStat { name: "ix_2".into(), ..index }),
    ];
    for (what, change) in changes {
        let mut captures = Captures::new(NEW_IDS);
        assert_eq!(captures.days(&noon(8), unread("ix", start)), 7.5);
        assert_eq!(captures.days(&noon(10), recreated(change(unread("ix", start)))), 1.0, "{what}");
    }

    let mut captures = Captures::new(NEW_IDS);
    captures.days(&noon(8), unread("ix", start));
    let used = IndexStat { reads: Some(1.0), ..unread("ix", start) };
    assert_eq!(captures.read(&noon(9), vec![used]), [None]);
    let after_a_restart = unread("ix", "2026-03-10T00:00:00Z");
    assert_eq!(captures.days(&noon(10), after_a_restart), 0.5);
}

/// The table changes with every rebuild of an index, and a new index can have the number of an old one.
#[test]
fn a_table_that_changed_since_the_last_capture_loses_only_that_time() {
    let start = "2026-03-01T00:00:00Z";
    let changed = || IndexStat { created_at_latest: Some("2026-03-09T00:00:00Z".into()), ..unread("ix", start) };
    for (reads, days) in [(REUSES_IDS, 7.5), (NEW_IDS, 9.5)] {
        let mut captures = Captures::new(reads);
        captures.days(&noon(8), unread("ix", start));
        assert_eq!(captures.days(&noon(10), changed()), days);
        assert_eq!(captures.days(&noon(11), changed()), days + 1.0);
    }
}

/// PostgreSQL doesn't say how old an index is.
#[test]
fn an_index_of_unknown_age_counts_from_the_first_capture_that_has_it() {
    let start = "2025-06-01T00:00:00Z";
    let unknown = || IndexStat { created_at_latest: None, ..unread("ix", start) };
    let mut captures = Captures::new(NEW_IDS);
    assert_eq!(captures.days(&noon(1), unknown()), 0.0);
    assert_eq!(captures.days(&noon(8), unknown()), 7.0);

    let mut index = unknown();
    count_unread(read(&noon(9)), NEW_IDS, vec![SavedIndex { index: &mut index, id: "ix" }], None).unwrap();
    assert_eq!(index.created_at_latest, Some(noon(9)), "alone, a capture can't say that it's older");
}

/// Only an index that somebody used has a time of its own, and all of them started together.
#[test]
fn the_oldest_time_on_any_index_is_the_start_for_all_of_them() {
    let mut used = IndexStat { reads: Some(9.0), ..unread("used", "2026-03-01T00:00:00Z") };
    let mut never_touched = IndexStat { counters_since: None, ..unread("ix", "") };
    let mut not_counted = IndexStat { reads: None, ..unread("heap", "2026-03-04T00:00:00Z") };
    let indexes = [&mut used, &mut never_touched, &mut not_counted].map(|index| SavedIndex { index, id: "id" });
    count_unread(read(&noon(8)), REUSES_IDS, indexes.into(), Some(&EarlierPages::default())).unwrap();
    assert_eq!((used.unread_days, never_touched.unread_days, not_counted.unread_days), (None, Some(7.5), None));
    assert_eq!(never_touched.counters_since, used.counters_since);
    assert_eq!(not_counted.counters_since, None);
}

#[test]
fn a_day_has_one_page_with_what_its_last_capture_knows() {
    let start = "2026-03-01T00:00:00Z";
    let mut captures = Captures::new(REUSES_IDS);
    captures.read("2026-03-08T06:00:00Z", vec![unread("a", start), unread("b", start)]);
    let used = IndexStat { reads: Some(1.0), ..unread("b", start) };
    captures.read("2026-03-08T12:30:00Z", vec![unread("a", start), used]);
    let [page] = captures.kept.hours.as_slice() else { panic!("one day") };
    assert_eq!(page.entries.len(), 2, "the database and one index: {:?}", page.entries);
    assert_eq!(page.hour, UtcHour::containing(&UtcInstant::parse("2026-03-08T00:00:00Z").unwrap()));
    assert!(page.is_valid());
}

#[test]
fn a_capture_that_is_analyzed_again_says_the_same() {
    let restart = "2026-03-06T00:00:00Z";
    let mut captures = Captures::new(REUSES_IDS);
    captures.days(&noon(5), unread("ix", "2026-03-01T00:00:00Z"));
    captures.days("2026-03-08T06:00:00Z", unread("ix", restart));
    let days = captures.days(&noon(8), unread("ix", restart));
    let mut again = unread("ix", restart);
    let saved = vec![SavedIndex { index: &mut again, id: "ix" }];
    let page = count_unread(read(&noon(8)), REUSES_IDS, saved, Some(&captures.kept)).unwrap();
    assert_eq!((again.unread_days, page.as_ref()), (Some(days), captures.kept.hours.last()));
}

#[test]
fn what_another_database_or_another_copy_counted_adds_nothing() {
    let changes: [fn(&mut HourPage); 3] =
        [|page| page.scope.push('x'), |page| page.source.push('x'), |page| page.epoch.push('x')];
    for change in changes {
        let mut captures = Captures::new(REUSES_IDS);
        captures.days(&noon(8), unread("ix", "2026-03-01T00:00:00Z"));
        captures.kept.hours.iter_mut().for_each(change);
        assert_eq!(captures.days(&noon(10), unread("ix", "2026-03-10T00:00:00Z")), 0.5);
    }
}

#[test]
fn only_the_largest_indexes_are_kept_and_the_rest_still_have_their_own_counters() {
    let start = "2026-03-01T00:00:00Z";
    let of_size =
        |nth: usize| IndexStat { size_bytes: Some(1_048_576.0 + nth as f64), ..unread(&format!("ix_{nth}"), start) };
    let mut captures = Captures::new(REUSES_IDS);
    let days = captures.read(&noon(4), (0..=MOST_INDEXES).map(of_size).collect());
    assert!(days.iter().all(|days| *days == Some(3.5)));
    assert_eq!(captures.kept.hours[0].entries.len(), 1 + MOST_INDEXES);
    // The smallest one starts anew after a restart.
    let after = |nth| IndexStat { counters_since: Some("2026-03-05T00:00:00Z".into()), ..of_size(nth) };
    assert_eq!(captures.read(&noon(5), vec![after(0), after(1)]), [Some(0.5), Some(3.5)]);
}
