//! How the time without reads adds up over the restarts of a server, and what it starts over for.
use super::*;
use crate::ledger::{Taken, take};
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::catalog::IndexUsageScope;
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

/// An engine that gives a new index the free number of another one.
const REUSES_IDS: SavedIndexReads =
    SavedIndexReads { scope: IndexUsageScope::ConnectedMember, new_index_has_new_id: false, id_names_member: None };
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
        let page =
            count_unread(read(at), self.reads, saved, None, Some(&self.kept)).unwrap().page.expect("somebody keeps it");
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

const START: &str = "2026-03-01T00:00:00Z";

/// A table with an unread index, after this change. Each counted so many writes, and its oldest counter is from this time.
fn changed_table(changed: &str, [clustered, index]: [(f64, &str); 2]) -> Vec<IndexStat> {
    let mut rows = vec![unread("pk", START), unread("ix", START)];
    (rows[0].is_clustered, rows[0].is_primary_key, rows[0].reads) = (true, true, Some(40.0));
    for (row, (writes, counted_since)) in rows.iter_mut().zip([clustered, index]) {
        row.created_at_latest = Some(changed.into());
        (row.writes, row.counters_since) = (Some(writes), Some(counted_since.into()));
    }
    rows
}

/// The days of the index after a capture on the 8th, at which the table had been written 500 times and the index 300 times,
/// and another on the 10th. The table changed on the 9th. Something else has counted since the 1st.
fn days_after_a_change(rows: [(f64, &str); 2]) -> f64 {
    let (fifth, ninth) = ("2026-03-05T00:00:00Z", "2026-03-09T00:00:00Z");
    let mut captures = Captures::new(REUSES_IDS);
    let other = || IndexStat { table: "customers".into(), reads: Some(3.0), ..unread("other", START) };
    for (day, changed, rows) in [(8, "2026-02-01T00:00:00Z", [(500.0, fifth), (300.0, fifth)]), (10, ninth, rows)] {
        let mut indexes = changed_table(changed, rows);
        indexes.push(other());
        let days = captures.read(&noon(day), indexes);
        if day == 10 {
            return days[1].unwrap();
        }
        assert_eq!(days[1], Some(7.5));
    }
    unreachable!()
}

/// The table changes with every rebuild of an index, and a new index can have the number of an old one. SQL Server keeps the
/// counters of an index that it rebuilds, and a new index has none yet.
#[test]
fn an_index_of_a_table_that_changed_is_the_same_one_only_if_its_counters_prove_it() {
    let (capture, later) = (noon(8), "2026-03-08T12:00:01Z");
    let (same, new) = (9.5, 1.5);
    for (what, rows, days) in [
        ("more writes than the table had since the capture", [(700.0, later), (201.0, later)], same),
        ("as many writes as the table had since the capture", [(700.0, later), (200.0, later)], new),
        ("nobody wrote to either of them", [(500.0, later), (300.0, later)], new),
        ("the table's own count went back", [(499.0, later), (300.0, later)], new),
        ("nobody counted the table's writes", [(0.0, later), (300.0, later)], new),
        ("its counters have a time from before the capture", [(0.0, later), (0.0, &capture)], same),
    ] {
        assert_eq!(days_after_a_change(rows), days, "{what}");
    }
}

/// Then the capture before says nothing about the writes since.
#[test]
fn a_restart_leaves_no_proof_that_an_index_is_the_same_one() {
    let (restart, rebuilt) = ("2026-03-09T00:00:00Z", "2026-03-10T00:00:00Z");
    let mut captures = Captures::new(REUSES_IDS);
    captures.read(&noon(8), changed_table(START, [(500.0, START), (300.0, START)]));
    let after = |changed| changed_table(changed, [(900.0, restart), (800.0, restart)]);
    assert_eq!(captures.read(&noon(10), after(rebuilt))[1], Some(0.5));
    // A table that didn't change has the same indexes.
    let mut captures = Captures::new(REUSES_IDS);
    captures.read(&noon(8), changed_table(START, [(500.0, START), (300.0, START)]));
    assert_eq!(captures.read(&noon(10), after(START))[1], Some(7.5));
}

/// Somebody else dates its indexes, so it needs no count of the writes.
#[test]
fn only_an_engine_that_uses_numbers_again_saves_the_writes_of_its_tables() {
    for (reads, is_saved) in [(REUSES_IDS, true), (NEW_IDS, false)] {
        let mut captures = Captures::new(reads);
        captures.read(&noon(8), changed_table(START, [(500.0, START), (300.0, START)]));
        let page = &captures.kept.hours[0];
        assert_eq!(page.measured.contains(&LedgerMeasure::IndexWrites), is_saved);
        let saved = page.entries.iter().filter(|(key, _)| key.measure == LedgerMeasure::IndexWrites);
        assert_eq!(
            saved.map(|(_, value)| value.size()).collect::<Vec<_>>(),
            if is_saved { vec![500.0] } else { vec![] }
        );
        assert!(page.is_valid());
    }
}

/// Every index of a database can look new after one night of maintenance.
#[test]
fn an_index_is_as_old_as_the_days_that_captures_know_of_it() {
    let rebuilt = "2026-03-15T00:00:00Z";
    let changed = |name| IndexStat { created_at_latest: Some(rebuilt.into()), ..unread(name, START) };
    let mut captures = Captures::new(REUSES_IDS);
    captures.days(&noon(14), unread("ix", START));
    let mut indexes = [changed("ix"), changed("new")];
    let names = ["ix", "new"];
    let saved = indexes.iter_mut().zip(names).map(|(index, id)| SavedIndex { index, id }).collect();
    count_unread(read(&noon(15)), REUSES_IDS, saved, None, Some(&captures.kept)).unwrap();
    let of = |nth: usize| (indexes[nth].unread_days.unwrap(), indexes[nth].created_at_latest.as_deref().unwrap());
    assert_eq!(of(0), (14.5, START));
    assert_eq!(of(1), (0.5, rebuilt), "no capture had it");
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
    count_unread(read(&noon(9)), NEW_IDS, vec![SavedIndex { index: &mut index, id: "ix" }], None, None).unwrap();
    assert_eq!(index.created_at_latest, Some(noon(9)), "alone, a capture can't say that it's older");
}

/// A capture that has the index first proves that it was there. The one that a page left out can always be new.
#[test]
fn a_page_says_since_when_an_index_was_there_that_somebody_reads() {
    let start = "2025-06-01T00:00:00Z";
    let read_by_somebody = |nth: usize| IndexStat {
        created_at_latest: None,
        reads: Some(5.0),
        size_bytes: Some(1_048_576.0 + nth as f64),
        ..unread(&format!("ix_{nth}"), start)
    };
    let mut kept = EarlierPages::default();
    let mut capture = |day| {
        let mut indexes: Vec<_> = (0..=MOST_INDEXES).map(read_by_somebody).collect();
        let names: Vec<_> = indexes.iter().map(|index| index.name.clone()).collect();
        let saved = indexes.iter_mut().zip(&names).map(|(index, id)| SavedIndex { index, id }).collect();
        kept.hours.extend(count_unread(read(&noon(day)), NEW_IDS, saved, None, Some(&kept)).unwrap().page);
        let of = |nth: usize| (indexes[nth].created_at_latest.clone(), indexes[nth].counters_since.clone());
        (of(MOST_INDEXES), of(0))
    };
    let new_on = |day| (Some(noon(day)), Some(noon(day)));
    assert_eq!(capture(1), (new_on(1), new_on(1)));
    assert_eq!(capture(8), ((Some(noon(1)), Some(start.into())), new_on(8)));
}

/// Only an index that somebody used has a time of its own, and all of them started together.
#[test]
fn the_oldest_time_on_any_index_is_the_start_for_all_of_them() {
    let mut used = IndexStat { reads: Some(9.0), ..unread("used", "2026-03-01T00:00:00Z") };
    let mut never_touched = IndexStat { counters_since: None, ..unread("ix", "") };
    let mut not_counted = IndexStat { reads: None, ..unread("heap", "2026-03-04T00:00:00Z") };
    let indexes = [&mut used, &mut never_touched, &mut not_counted].map(|index| SavedIndex { index, id: "id" });
    count_unread(read(&noon(8)), REUSES_IDS, indexes.into(), None, Some(&EarlierPages::default())).unwrap();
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
    let page = count_unread(read(&noon(8)), REUSES_IDS, saved, None, Some(&captures.kept)).unwrap().page;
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

/// Three members of a cluster behind one address, which leads to another one each time.
struct Cluster {
    kept: EarlierPages,
}

const COUNTS_ITSELF: SavedIndexReads = SavedIndexReads { scope: IndexUsageScope::ObservedMembers, ..NEW_IDS };

impl Cluster {
    fn others(asked: &str) -> Vec<OtherMember> {
        let others = ["a", "b", "c"].into_iter().filter(|name| *name != asked);
        others.map(|name| OtherMember { name: name.into(), source: format!("indexes-{name}") }).collect()
    }

    /// What a capture says that `member` answered, and which members nobody knows enough about.
    fn read(&mut self, member: &str, at: &str, reads: f64) -> (IndexStat, Vec<String>) {
        let mut index = IndexStat { reads: Some(reads), ..unread("ix", "2026-03-01T00:00:00Z") };
        let read = ReadInterval { source: format!("indexes-{member}"), ..read(at) };
        let others = Self::others(member);
        let saved = vec![SavedIndex { index: &mut index, id: "ix" }];
        let counted = count_unread(read, COUNTS_ITSELF, saved, Some(&others), Some(&self.kept)).unwrap();
        self.kept.hours.push(counted.page.expect("somebody keeps it"));
        let unknown = counted.unknown.iter().map(|member| member.name.clone()).collect();
        (index, unknown)
    }
}

#[test]
fn nobody_read_an_index_only_if_no_member_of_the_cluster_did() {
    let mut cluster = Cluster { kept: EarlierPages::default() };
    let (index, unknown) = cluster.read("a", &noon(8), 0.0);
    assert_eq!((index.reads, index.unread_days, unknown), (None, None, vec!["b".into(), "c".into()]));
    let (index, unknown) = cluster.read("b", &noon(9), 0.0);
    assert_eq!((index.reads, index.unread_days, unknown), (None, None, vec!["c".into()]));
    // Until the 8th, when `a` answered, all three had counted for a week and a half day.
    let (index, unknown) = cluster.read("c", &noon(10), 0.0);
    assert_eq!((index.reads, index.unread_days, unknown), (Some(0.0), Some(7.5), vec![]));

    let mut cluster = Cluster { kept: EarlierPages::default() };
    cluster.read("a", &noon(8), 900.0);
    cluster.read("b", &noon(9), 30.0);
    let (index, unknown) = cluster.read("c", &noon(10), 0.0);
    assert_eq!((index.reads, index.unread_days, unknown), (Some(930.0), Some(0.0), vec![]));
    assert_eq!(index.counters_since.as_deref(), Some("2026-03-01T00:00:00Z"));
}

/// What it counted a week ago says nothing about today.
#[test]
fn a_member_that_nobody_asked_for_a_week_is_unknown_again() {
    let mut cluster = Cluster { kept: EarlierPages::default() };
    cluster.read("a", &noon(8), 0.0);
    cluster.read("b", &noon(14), 0.0);
    assert_eq!(cluster.read("c", &noon(15), 0.0).1, Vec::<String>::new());
    assert_eq!(cluster.read("c", &noon(16), 0.0).1, ["a"]);
}

/// The members can have started at different times, and only the time that all of them counted is compared.
#[test]
fn the_reads_of_a_cluster_are_counted_since_its_last_member_started() {
    let mut cluster = Cluster { kept: EarlierPages::default() };
    cluster.read("a", &noon(8), 5.0);
    cluster.read("b", &noon(8), 5.0);
    let mut index = IndexStat { reads: Some(1.0), ..unread("ix", "2026-03-07T00:00:00Z") };
    let read = ReadInterval { source: "indexes-c".into(), ..read(&noon(9)) };
    let saved = vec![SavedIndex { index: &mut index, id: "ix" }];
    count_unread(read, COUNTS_ITSELF, saved, Some(&Cluster::others("c")), Some(&cluster.kept)).unwrap();
    assert_eq!((index.reads, index.counters_since.as_deref()), (Some(11.0), Some("2026-03-07T00:00:00Z")));
}

/// Its sessions moved to the other members, but the week before they still needed the index there.
#[test]
fn a_member_that_left_the_cluster_still_speaks_for_a_week() {
    let mut cluster = Cluster { kept: EarlierPages::default() };
    cluster.read("a", &noon(8), 900.0);
    cluster.read("b", &noon(9), 0.0);
    let read_by_c = |at: &str| {
        let mut index = unread("ix", "2026-03-01T00:00:00Z");
        let read = ReadInterval { source: "indexes-c".into(), ..read(at) };
        let saved = vec![SavedIndex { index: &mut index, id: "ix" }];
        let listed = [OtherMember { name: "b".into(), source: "indexes-b".into() }];
        let counted = count_unread(read, COUNTS_ITSELF, saved, Some(&listed), Some(&cluster.kept)).unwrap();
        assert!(counted.unknown.is_empty());
        (index.reads, index.unread_days)
    };
    assert_eq!(read_by_c(&noon(10)), (Some(900.0), Some(0.0)));
    assert_eq!(read_by_c(&noon(16)), (Some(0.0), Some(8.5)));
}

/// Each member lists the same indexes. But a page has room for only some of them, and then one count is missing.
#[test]
fn an_index_that_another_member_left_out_was_counted_only_since_now() {
    let mut cluster = Cluster { kept: EarlierPages::default() };
    cluster.read("a", &noon(8), 5.0);
    cluster.read("b", &noon(9), 5.0);
    let captured = |id: &str| {
        let mut index = IndexStat { created_at_latest: None, reads: Some(1.0), ..unread("ix", "2026-03-01T00:00:00Z") };
        let read = ReadInterval { source: "indexes-c".into(), ..read(&noon(10)) };
        let saved = vec![SavedIndex { index: &mut index, id }];
        count_unread(read, COUNTS_ITSELF, saved, Some(&Cluster::others("c")), Some(&cluster.kept)).unwrap();
        (index.reads, index.created_at_latest, index.counters_since)
    };
    assert_eq!(captured("ix"), (Some(11.0), Some(noon(8)), Some("2026-03-01T00:00:00Z".into())));
    assert_eq!(captured("another"), (None, Some(noon(10)), Some(noon(10))));
}
