//! Which of two indexes is one too many, and when an index nobody read may go.
use super::*;
use culprit_check_kit::{
    settings::parse_epoch_seconds,
    test_support::{
        ScanFixture,
        profile::{PROFILE, capabilities},
    },
};
use culprit_model::{format::iso_from_epoch, profile::CapabilityProfile};

type Change = fn(&mut IndexStat);
type ChangeWith<'a> = &'a dyn Fn(&mut IndexStat);

const TAKEN_AT: &str = ScanFixture::TAKEN_AT;
const MONTH: Usage =
    Usage { scope: Some(IndexUsageScope::AllReadMembers), watched_days: Some(30.0), every_index_matters: false };
/// A month of counting on the server Culprit is connected to.
const MONTH_HERE: Usage = Usage { scope: Some(IndexUsageScope::ConnectedMember), ..MONTH };

/// An engine that keeps indexes it couldn't finish building.
static KEEPS_INVALID: Profile = Profile {
    capabilities: &CapabilityProfile { supports_vacuum_and_not_valid_constraints: true, ..capabilities(false) },
    ..PROFILE
};
/// An engine that refuses to drop the last index behind a foreign key.
static NEEDS_BACKING: Profile = Profile {
    capabilities: &CapabilityProfile { foreign_key_requires_backing_index: true, ..capabilities(false) },
    ..PROFILE
};

/// An index of 32 KB that was read 1,000 times.
fn index(name: &str, columns: &[&str]) -> IndexStat {
    let fixture = ScanFixture::healthy().index("orders", name, columns, |_| {}).admit();
    fixture.base().fields().indexes[0].clone()
}

fn with(name: &str, columns: &[&str], change: impl FnOnce(&mut IndexStat)) -> IndexStat {
    let mut index = index(name, columns);
    change(&mut index);
    index
}

fn reviewed<T>(profile: &Profile, rows: &[IndexStat], usage: Usage, read: impl FnOnce(&CatalogReview<'_>) -> T) -> T {
    let search = rows.iter().map(|row| SearchIndex::from_catalog(row, KeyLayout::Ordered)).collect();
    read(&CatalogReview::new(search, &[], usage, TAKEN_AT, profile))
}

/// Each index to drop, with the one that stays.
fn covered_on(profile: &Profile, rows: &[IndexStat]) -> Vec<(String, String)> {
    let names = |&(drop, keep): &(usize, usize)| (rows[drop].name.clone(), rows[keep].name.clone());
    reviewed(profile, rows, MONTH, |review| review.covered().iter().map(names).collect())
}

fn covered(rows: &[IndexStat]) -> Vec<(String, String)> {
    covered_on(&PROFILE, rows)
}

fn drops(name: &str, keeper: &str) -> Vec<(String, String)> {
    vec![(name.into(), keeper.into())]
}

#[test]
fn of_two_equal_indexes_the_less_useful_one_goes() {
    let pair = |change: fn(&mut IndexStat), other: fn(&mut IndexStat)| {
        covered(&[with("a", &["customer_id"], change), with("b", &["Customer_ID"], other)])
    };
    assert_eq!(pair(|_| {}, |_| {}), drops("b", "a"), "the later name, where nothing else tells them apart");
    assert_eq!(pair(|a| a.reads = Some(999.0), |_| {}), drops("a", "b"));
    assert_eq!(pair(|_| {}, |b| b.reads = Some(999.0)), drops("b", "a"));
    assert_eq!(pair(|a| a.reads = Some(1.0e6), |b| b.is_unique = true), drops("a", "b"), "unique values stay checked");
    assert_eq!(pair(|a| a.reads = Some(1.0e6), |b| b.is_primary_key = true), drops("a", "b"));
}

/// A rebuild makes a second index with the same keys, and a new wide index may never be finished.
#[test]
fn an_index_that_somebody_builds_neither_goes_nor_replaces_another() {
    use culprit_model::IndexState::{Building, Invalid, MaybeBuilding};
    let pairs = |state, disabled, rebuilt: &str, keys: &[&str]| {
        let new = with(rebuilt, keys, |index| {
            (index.state, index.is_disabled, index.reads) = (Some(state), disabled, None);
        });
        covered_on(&KEEPS_INVALID, &[index("by_day", &["day"]), new])
    };
    for (state, disabled) in [(Building, false), (MaybeBuilding, true)] {
        assert_eq!(pairs(state, disabled, "by_day_new", &["day"]), [], "{state:?}");
        assert_eq!(pairs(state, disabled, "wide", &["day", "id"]), [], "{state:?}");
    }
    assert_eq!(pairs(Invalid, true, "by_day_new", &["day"]), drops("by_day_new", "by_day"), "nobody was building it");
}

/// An index that does more than find rows is never the one to drop.
#[test]
fn an_index_with_a_job_of_its_own_is_never_one_too_many() {
    let jobs: [(&str, Change); 6] = [
        ("primary key", |index| index.is_primary_key = true),
        ("unique", |index| index.is_unique = true),
        ("clustered", |index| index.is_clustered = true),
        ("disabled", |index| index.is_disabled = true),
        ("no columns", |index| index.columns.clear()),
        ("partition", |index| index.partition_of = Some("app.orders".into())),
    ];
    for (job, change) in jobs {
        // `b` would go: it covers less and its name comes later.
        let rows = [index("a", &["customer_id", "day"]), with("b", &["customer_id"], change)];
        assert_eq!(covered(&rows), [], "{job}");
    }
}

#[test]
fn a_leading_part_of_a_wider_index_is_covered() {
    let wide = || index("wide", &["customer_id", "day"]);
    assert_eq!(covered(&[index("narrow", &["customer_id"]), wide()]), drops("narrow", "wide"));
    assert_eq!(covered(&[index("narrow", &["day"]), wide()]), []);
    let holds = |change: fn(&mut IndexStat)| covered(&[with("narrow", &["customer_id"], change), wide()]);
    assert_eq!(holds(|narrow| narrow.include = vec!["DAY".into()]), drops("narrow", "wide"), "the key holds it");
    assert_eq!(holds(|narrow| narrow.include = vec!["note".into()]), []);
    let included = with("wide", &["customer_id", "day"], |wide| wide.include = vec!["note".into()]);
    let narrow = with("narrow", &["customer_id"], |narrow| narrow.include = vec!["Note".into()]);
    assert_eq!(covered(&[narrow, included]), drops("narrow", "wide"));
}

/// A hash index finds only whole keys, so a longer one doesn't replace a shorter one.
#[test]
fn a_hash_index_covers_only_its_exact_key() {
    let hash = |name: &str, columns: &[&str]| with(name, columns, |index| index.kind = "HASH".into());
    assert_eq!(covered(&[hash("a", &["customer_id"]), hash("b", &["customer_id"])]), drops("b", "a"));
    assert_eq!(covered(&[hash("a", &["customer_id"]), hash("b", &["customer_id", "day"])]), []);
}

#[test]
fn only_an_index_that_does_the_same_work_can_replace_another() {
    let differences: [(&str, Change); 6] = [
        ("schema", |keeper| keeper.schema = "archive".into()),
        ("table", |keeper| keeper.table = "invoices".into()),
        ("disabled", |keeper| keeper.is_disabled = true),
        ("clustered", |keeper| keeper.is_clustered = true),
        ("kind", |keeper| keeper.kind = "gin".into()),
        ("filter", |keeper| keeper.filter = Some("day > 1".into())),
    ];
    for (difference, change) in differences {
        assert_eq!(
            covered(&[index("b", &["customer_id"]), with("a", &["customer_id", "day"], change)]),
            [],
            "{difference}"
        );
    }
    let another_table = with("a", &["customer_id", "day"], |keeper| keeper.table = "Orders".into());
    assert_eq!(covered(&[index("b", &["customer_id"]), another_table]), [], "PostgreSQL can have orders and Orders");
    assert_eq!(
        covered(&[index("same", &["customer_id"]), index("same", &["customer_id"])]),
        [],
        "one index seen twice"
    );
}

#[test]
fn an_index_with_another_comparison_rule_is_another_index() {
    let classes = |a: &[&str], b: &[&str]| {
        let class = |classes: &[&str]| Some(classes.iter().map(|&class| class.into()).collect());
        covered(&[
            with("a", &["name", "day"], |index| index.opclasses = class(a)),
            with("b", &["name"], |index| index.opclasses = class(b)),
        ])
    };
    assert_eq!(classes(&["text_ops", ""], &["TEXT_OPS "]), drops("b", "a"));
    assert_eq!(classes(&["text_ops", "date_ops"], &["text_ops"]), drops("b", "a"), "only the shared keys count");
    assert_eq!(classes(&["text_pattern_ops", ""], &["text_ops"]), []);
    assert_eq!(classes(&["NULLS LAST", ""], &[""]), [], "it serves another ORDER BY");

    let rows = [index("a", &["name"]), index("b", &["name"])];
    let sharded = ["region".to_owned()];
    let layouts = |a, b| {
        let rows = vec![SearchIndex::from_catalog(&rows[0], a), SearchIndex::from_catalog(&rows[1], b)];
        CatalogReview::new(rows, &[], MONTH, TAKEN_AT, &PROFILE).covered().len()
    };
    assert_eq!(layouts(KeyLayout::HashGroup(&sharded), KeyLayout::HashGroup(&sharded)), 1);
    assert_eq!(layouts(KeyLayout::HashGroup(&sharded), KeyLayout::Ordered), 0);
    assert_eq!(layouts(KeyLayout::Unknown, KeyLayout::Unknown), 0);
}

/// Where a failed build leaves its index behind, the one that works replaces it.
#[test]
fn an_index_that_was_never_finished_gives_way_to_one_that_was() {
    let unfinished = |unique: bool| {
        with("a", &["customer_id"], |index| {
            (index.is_disabled, index.is_unique, index.reads) = (true, unique, Some(5.0e6));
        })
    };
    let finished = |columns: &[&str], unique: bool| with("b", columns, |index| index.is_unique = unique);
    let covered = |rows: &[IndexStat]| covered_on(&KEEPS_INVALID, rows);
    assert_eq!(covered(&[unfinished(false), finished(&["customer_id"], false)]), drops("a", "b"));
    assert_eq!(covered(&[unfinished(true), finished(&["customer_id"], true)]), drops("a", "b"));
    assert_eq!(covered(&[unfinished(true), finished(&["customer_id"], false)]), [], "nothing checks the values yet");
    assert_eq!(covered(&[unfinished(true), finished(&["customer_id", "day"], true)]), []);
    let working = with("a", &["customer_id"], |index| index.is_unique = true);
    assert_eq!(covered(&[working, finished(&["customer_id", "day"], true)]), []);
    let unread = with("b", &["customer_id"], |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6)));
    assert_eq!(covered(&[unfinished(false), unread]), drops("a", "b"));
}

/// The wider index may be the one nobody needs.
#[test]
fn an_unused_index_replaces_no_index_in_use() {
    let kept = |narrow_reads: Option<f64>, wide_reads: f64| {
        let narrow = with("narrow", &["customer_id"], |index| index.reads = narrow_reads);
        let wide = with("wide", &["customer_id", "day"], |index| {
            (index.reads, index.size_bytes) = (Some(wide_reads), Some(1.0e6));
        });
        covered(&[narrow, wide]).len()
    };
    assert_eq!(kept(Some(1.0), 0.0), 0);
    assert_eq!(kept(Some(1.0), 1.0), 1);
    assert_eq!(kept(Some(0.0), 0.0), 1);
    assert_eq!(kept(None, 0.0), 1);
}

#[test]
fn an_index_is_unused_when_nobody_read_it_and_nothing_else_needs_it() {
    let created = |days: f64| Some(iso_from_epoch(parse_epoch_seconds(TAKEN_AT).unwrap() - days * 86_400.0));
    let unread = |change: &dyn Fn(&mut IndexStat)| {
        with("a", &["note"], |index| {
            (index.reads, index.size_bytes) = (Some(0.0), Some(64.0 * 1024.0));
            change(index);
        })
    };
    assert!(MONTH.proves_unused(&unread(&|_| {}), TAKEN_AT));
    assert!(MONTH.proves_unused(&unread(&|index| index.created_at_latest = created(7.0)), TAKEN_AT));
    let needed: [(&str, ChangeWith); 10] = [
        ("primary key", &|index| index.is_primary_key = true),
        ("unique", &|index| index.is_unique = true),
        ("clustered", &|index| index.is_clustered = true),
        ("disabled", &|index| index.is_disabled = true),
        ("partition", &|index| index.partition_of = Some("app.orders".into())),
        ("being built", &|index| index.state = Some(culprit_model::IndexState::Building)),
        ("read", &|index| index.reads = Some(1.0)),
        ("not counted", &|index| index.reads = None),
        ("small", &|index| index.size_bytes = Some(64.0 * 1024.0 - 1.0)),
        ("new", &|index| index.created_at_latest = created(6.9)),
    ];
    for (reason, change) in needed {
        assert!(!MONTH.proves_unused(&unread(change), TAKEN_AT), "{reason}");
    }
    let without_size = unread(&|index| index.size_bytes = None);
    assert!(!MONTH.proves_unused(&without_size, TAKEN_AT));
    assert!(Usage { every_index_matters: true, ..MONTH }.proves_unused(&without_size, TAKEN_AT));
    for usage in [
        Usage { scope: None, ..MONTH },
        MONTH_HERE,
        Usage { scope: Some(IndexUsageScope::ObservedMembers), ..MONTH },
        Usage { watched_days: Some(6.9), ..MONTH },
        Usage { watched_days: None, ..MONTH },
    ] {
        assert!(!usage.proves_unused(&unread(&|_| {}), TAKEN_AT));
    }
}

/// Another server may read it, so it is unread and not proven unused.
#[test]
fn one_servers_counts_say_only_that_nobody_read_an_index_there() {
    let index = with("a", &["note"], |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6)));
    let new = with("a", &["note"], |new| {
        (new.reads, new.size_bytes, new.created_at_latest) = (Some(0.0), Some(1.0e6), Some(TAKEN_AT.into()));
    });
    for scope in [IndexUsageScope::ConnectedMember, IndexUsageScope::ObservedMembers] {
        let usage = Usage { scope: Some(scope), ..MONTH };
        assert!(usage.unread(&index, TAKEN_AT) && !usage.proves_unused(&index, TAKEN_AT));
        assert!(!Usage { watched_days: Some(6.9), ..usage }.unread(&index, TAKEN_AT));
        assert!(!usage.unread(&new, TAKEN_AT));
    }
    assert!(!Usage { scope: None, ..MONTH }.unread(&index, TAKEN_AT), "nobody knows whose reads were counted");
}

/// The counters of a server that restarts often never cover a week themselves.
#[test]
fn days_that_a_collector_added_up_count_instead_of_the_counters_and_the_age() {
    let index = |days: f64| {
        with("a", &["note"], |index| {
            (index.reads, index.size_bytes, index.unread_days) = (Some(0.0), Some(1.0e6), Some(days));
            index.created_at_latest = Some(TAKEN_AT.into());
        })
    };
    let after_a_restart = Usage { watched_days: Some(0.5), ..MONTH_HERE };
    assert!(after_a_restart.unread(&index(7.0), TAKEN_AT));
    assert!(!after_a_restart.unread(&index(6.9), TAKEN_AT));
    assert!(!MONTH_HERE.unread(&index(6.9), TAKEN_AT), "a long life of the counters is part of the days");
    assert!(!Usage { scope: None, ..after_a_restart }.unread(&index(30.0), TAKEN_AT));
    let read = IndexStat { reads: Some(1.0), ..index(30.0) };
    assert!(!after_a_restart.unread(&read, TAKEN_AT));
}

/// Dropping both would leave the reads of the first without an index.
#[test]
fn an_unread_index_that_takes_over_anothers_reads_isnt_called_unused() {
    let unused = |narrow: &dyn Fn(&mut IndexStat), usage| {
        let narrow = with("narrow", &["customer_id"], narrow);
        let wide = with("wide", &["customer_id", "day"], |index| {
            (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6));
        });
        reviewed(&KEEPS_INVALID, &[narrow, wide], usage, |review| (review.covered().len(), review.unused().len()))
    };
    assert_eq!(unused(&|index| index.reads = Some(1.0), MONTH_HERE), (1, 0));
    assert_eq!(unused(&|index| index.reads = Some(0.0), MONTH_HERE), (1, 0), "another server may read the narrow one");
    assert_eq!(unused(&|index| index.reads = Some(0.0), MONTH), (1, 1));
    assert_eq!(unused(&|index| index.is_disabled = true, MONTH_HERE), (1, 1), "nothing reads a disabled one");
    assert_eq!(unused(&|index| index.reads = Some(1.0), MONTH), (0, 1), "the wide one is surely the one to drop");
}

/// `barely` has the first key of `wide` and none that `wide` lacks.
fn barely(change: impl FnOnce(&mut IndexStat)) -> IndexStat {
    with("barely", &["customer_id", "note"], |index| {
        index.reads = Some(10.0);
        change(index);
    })
}

fn wide(change: impl FnOnce(&mut IndexStat)) -> IndexStat {
    with("wide", &["customer_id", "day", "note"], change)
}

fn overlaps(rows: &[IndexStat], usage: Usage) -> Vec<(usize, usize)> {
    reviewed(&PROFILE, rows, usage, |review| review.overlapping())
}

#[test]
fn an_index_read_a_hundredth_as_often_as_one_that_holds_its_keys_overlaps_it() {
    let read = |barely_reads: Option<f64>, wide_reads: Option<f64>| {
        !overlaps(&[barely(|index| index.reads = barely_reads), wide(|index| index.reads = wide_reads)], MONTH)
            .is_empty()
    };
    assert!(read(Some(10.0), Some(1_000.0)));
    assert!(!read(Some(10.1), Some(1_000.0)));
    assert!(!read(Some(1.0), Some(999.0)));
    assert!(!read(None, Some(1_000.0)));
    assert!(!read(Some(1.0), None));
    let building = |index: &mut IndexStat| index.state = Some(culprit_model::IndexState::Building);
    assert!(overlaps(&[barely(|_| {}), wide(building)], MONTH).is_empty(), "nobody can read it instead yet");
    assert!(overlaps(&[barely(building), wide(|_| {})], MONTH).is_empty(), "nobody could read it so far");

    let pair = [barely(|_| {}), wide(|_| {})];
    assert!(!overlaps(&pair, Usage { watched_days: Some(7.0), ..MONTH }).is_empty());
    assert!(overlaps(&pair, Usage { watched_days: Some(6.9), ..MONTH }).is_empty());
    assert!(!overlaps(&pair, MONTH_HERE).is_empty());
    assert!(overlaps(&pair, Usage { watched_days: Some(6.9), ..MONTH_HERE }).is_empty());
    assert!(overlaps(&pair, Usage { scope: None, ..MONTH }).is_empty());
}

/// Dropping the one because of the other, and that one because of a third, would leave no index with both keys first.
#[test]
fn an_index_that_takes_over_anothers_reads_isnt_barely_read() {
    let listed = |narrow_reads: f64, usage| {
        let narrow = with("narrow", &["customer_id", "note"], |index| index.reads = Some(narrow_reads));
        let keeper = with("keeper", &["customer_id", "note", "total"], |index| index.reads = Some(3.0));
        let popular = with("popular", &["customer_id", "total", "note"], |index| index.reads = Some(500_000.0));
        reviewed(&PROFILE, &[narrow, keeper, popular], usage, |review| {
            (review.covered().to_vec(), review.overlapping())
        })
    };
    assert_eq!(listed(50_000.0, MONTH), (vec![(0, 1)], vec![]));
    assert_eq!(listed(0.0, MONTH_HERE), (vec![(0, 1)], vec![]), "another server may read the narrow one");
    assert_eq!(listed(0.0, MONTH), (vec![(0, 1)], vec![(1, 2)]));
}

#[test]
fn an_index_with_a_job_of_its_own_overlaps_nothing() {
    let new = iso_from_epoch(parse_epoch_seconds(TAKEN_AT).unwrap() - 86_400.0);
    let jobs: [(&str, ChangeWith); 8] = [
        ("primary key", &|index| index.is_primary_key = true),
        ("unique", &|index| index.is_unique = true),
        ("clustered", &|index| index.is_clustered = true),
        ("disabled", &|index| index.is_disabled = true),
        ("filter", &|index| index.filter = Some("day > 1".into())),
        ("partition", &|index| index.partition_of = Some("app.orders".into())),
        ("unused", &|index| (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6))),
        ("new", &|index| index.created_at_latest = Some(new.clone())),
    ];
    for (job, change) in jobs {
        // The wide index has the same filter, so only the job is left to keep the narrow one.
        let filter = barely(change).filter;
        assert!(overlaps(&[barely(change), wide(|index| index.filter = filter)], MONTH).is_empty(), "{job}");
    }
    let small = barely(|index| index.reads = Some(0.0));
    assert_eq!(overlaps(&[small, wide(|_| {})], MONTH), [(0, 1)], "never read, but too small to be called unused");
    let covered = with("barely", &["customer_id"], |index| index.reads = Some(10.0));
    assert!(overlaps(&[covered, wide(|_| {})], MONTH).is_empty(), "it is one too many already");
}

#[test]
fn the_wider_index_starts_with_the_same_key_and_holds_the_others() {
    let beside = |columns: &[&str]| overlaps(&[barely(|_| {}), with("wide", columns, |_| {})], MONTH).len();
    assert_eq!(beside(&["Customer_ID", "day", "NOTE"]), 1);
    assert_eq!(beside(&["day", "customer_id", "note"]), 0);
    assert_eq!(beside(&["customer_id", "day"]), 0);
    assert_eq!(beside(&["customer_id", "note"]), 0, "an equal index is one too many, not an overlap");
    let other_table = wide(|index| index.table = "invoices".into());
    assert!(overlaps(&[barely(|_| {}), other_table], MONTH).is_empty());

    let rows = [barely(|_| {}), wide(|_| {}), wide(|index| (index.name, index.reads) = ("busy".into(), Some(5_000.0)))];
    assert_eq!(overlaps(&rows, MONTH)[0], (0, 2), "the busiest of them stays");
    let twice = [barely(|_| {}), barely(|_| {}), wide(|_| {})];
    assert_eq!(overlaps(&twice, MONTH), [(0, 2)], "one index seen twice is reported once");

    let (row, other) = (barely(|_| {}), wide(|_| {}));
    let sharded = ["customer_id".to_owned()];
    let rows = vec![
        SearchIndex::from_catalog(&row, KeyLayout::HashGroup(&sharded)),
        SearchIndex::from_catalog(&other, KeyLayout::Ordered),
    ];
    assert!(CatalogReview::new(rows, &[], MONTH, TAKEN_AT, &PROFILE).overlapping().is_empty());
}

#[test]
fn an_unused_index_is_reported_once_and_never_where_a_foreign_key_needs_it() {
    let unread = |name: &str, columns: &[&str]| {
        with(name, columns, |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6)))
    };
    let unused = |profile: &Profile, rows: &[IndexStat], keys: &[ForeignKey]| {
        let search = rows.iter().map(|row| SearchIndex::from_catalog(row, KeyLayout::Ordered)).collect();
        CatalogReview::new(search, keys, MONTH, TAKEN_AT, profile).unused()
    };
    let rows = [unread("a", &["customer_id"]), unread("b", &["note"]), index("c", &["day"])];
    assert_eq!(unused(&PROFILE, &rows, &[]), [0, 1]);
    let covered = [unread("a", &["customer_id"]), unread("b", &["customer_id", "day"])];
    assert_eq!(unused(&PROFILE, &covered, &[]), [1], "the other is reported as one too many");

    let key = |table: &str| {
        let fixture = ScanFixture::healthy().foreign_key(table, "customer_id", "customers", |_| {}).admit();
        fixture.base().fields().foreign_keys.to_vec()
    };
    assert_eq!(unused(&NEEDS_BACKING, &rows, &key("orders")), [1]);
    assert_eq!(unused(&NEEDS_BACKING, &rows, &key("invoices")), [0, 1]);
    assert_eq!(unused(&PROFILE, &rows, &key("orders")), [0, 1], "an engine that finds the rows without it");
}

#[test]
fn an_index_leads_a_foreign_key_when_it_starts_with_all_its_columns() {
    let key = |columns: &[&str]| {
        let fixture = ScanFixture::healthy()
            .foreign_key("orders", "customer_id", "customers", |key| {
                key.columns = columns.iter().map(|&column| column.into()).collect();
            })
            .admit();
        fixture.base().fields().foreign_keys[0].clone()
    };
    let leads = |index: &IndexStat, columns: &[&str]| {
        SearchIndex::from_catalog(index, KeyLayout::Ordered).leads_foreign_key(&key(columns))
    };
    let two = index("a", &["region", "customer_id", "day"]);
    assert!(leads(&two, &["customer_id", "region"]), "in any order");
    assert!(!leads(&two, &["customer_id"]));
    assert!(!leads(&index("a", &["region"]), &["region", "customer_id"]));
    assert!(!leads(&two, &[]));
    assert!(leads(&with("a", &["region"], |index| index.schema = "APP".into()), &["region"]));
    assert!(!leads(&with("a", &["region"], |index| index.schema = "archive".into()), &["region"]));
    assert!(!leads(&with("a", &["region"], |index| index.table = "invoices".into()), &["region"]));
    let sharded = ["region".to_owned()];
    let by_region = SearchIndex::from_catalog(&two, KeyLayout::HashGroup(&sharded));
    assert!(by_region.leads_foreign_key(&key(&["region", "customer_id"])));
    let unknown = SearchIndex::from_catalog(&two, KeyLayout::Unknown);
    assert!(!unknown.leads_foreign_key(&key(&["region"])));
}
