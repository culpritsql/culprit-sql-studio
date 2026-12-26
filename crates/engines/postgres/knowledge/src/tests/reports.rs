//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, CheckText, SharedCheck,
    counter_period::{CounterPeriod, CounterWindow},
    engine_policy::AnalysisPolicies,
    outlook::{EarlierLevel, EarlierLevels},
    own_checks::IndexUse,
    test_support::{
        FixtureScan, ScanFixture, assert_reports, checks_without_a_scan, counted_for, findings, findings_prepared, run,
        severity,
    },
};
use culprit_model::{
    AdviceDisclosure, AttachedIndexPart, Counter, CounterStart, IndexState, MissingIndexPart, MissingIndexParts,
    PartOwner, PartitionKind, RelationName, Severity,
    catalog::{TableStat, TableStorage},
    cause::CauseSubject,
    finding::{Category, Confidence, Finding},
    key,
    ledger::UtcHour,
    outlook::Outlook,
    resources::{SignalUnit, signal_id},
    workload::{ParallelWorkerCounts, QueryCosts},
};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;

use crate::{
    checkpoint_pressure::CheckpointPressureDiagnosis,
    checks::config::PostgresConfigDiagnosis,
    dead_rows::DeadRowsDiagnosis,
    family::invalid_index::InvalidIndexCheck,
    hot_updates::HotUpdatesDiagnosis,
    jit_overhead::JitOverheadDiagnosis,
    multixact::{AgeReading, MultixactAgeDiagnosis},
    settings::DATABASE_FROZEN_XID_AGE,
    table_bloat::TableBloatDiagnosis,
    worker_shortfall::ParallelWorkerShortfallDiagnosis,
    xid_age::XidAgeDiagnosis,
};

const MILLION: f64 = 1_000_000.0;
const MB: f64 = 1024.0 * 1024.0;

fn healthy() -> ScanFixture {
    ScanFixture::shipped(&culprit_postgres_portable::PROFILE)
}

/// A reader dates the counters of each table, and no scan has a clock for all of them.
fn ten_days() -> CounterWindow {
    let period = CounterPeriod { start: key!("support.since.reset"), days: Some(10.0) };
    CounterWindow { period, days: Some(10.0), say_per_day: true, may_have_reset: false, named_by_engine: false }
}

fn storage(table: &mut TableStat) -> &mut TableStorage {
    table.storage.get_or_insert_default()
}

/// Other engines report their last partition under this name, through a check that they share.
#[test]
fn the_check_for_table_space_has_the_name_of_its_findings() {
    assert_eq!(crate::table_bloat::DECLARATION.id, *culprit_check_kit::partition_tail::TABLE_CAPACITY_FAMILY);
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), crate::PostgresCheck::ALL, &[SharedCheck::Config]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}

#[test]
fn checkpoints_that_wal_volume_may_have_requested_report() {
    let checkpoints = |requested_percent, total| {
        let fixture = healthy()
            .signal(signal_id::CHECKPOINTS_REQUESTED, requested_percent, SignalUnit::Percent)
            .signal(signal_id::CHECKPOINTS, total, SignalUnit::Count)
            .admit();
        findings(&fixture, &CheckpointPressureDiagnosis)
    };
    assert_reports("checkpoint-pressure:max_wal_size", Severity::Low, checkpoints(100.0, 1_000.0));

    assert_eq!(severity(checkpoints(30.0, 10.0)), Some(Severity::Low));
    assert_eq!(severity(checkpoints(29.9, 1_000.0)), None);
    assert_eq!(severity(checkpoints(100.0, 9.0)), None);
}

#[test]
fn transaction_ids_that_vacuum_leaves_to_age_report() {
    let multixacts = |age, freeze_max_age| {
        let fixture = healthy().admit();
        let ages = fixture.contributed(vec![AgeReading { subject: "app.orders", age, freeze_max_age }]);
        findings(&fixture, &MultixactAgeDiagnosis::bind(ages))
    };
    assert_reports("multixact-age:orders", Severity::High, multixacts(2_000.0 * MILLION, None));
    assert_eq!(severity(multixacts(800.0 * MILLION - 1.0, None)), None);
    assert_eq!(severity(multixacts(800.0 * MILLION, None)), Some(Severity::Low));
    assert_eq!(severity(multixacts(1_200.0 * MILLION - 1.0, None)), Some(Severity::Low));
    assert_eq!(severity(multixacts(1_200.0 * MILLION, None)), Some(Severity::High));
    assert_eq!(severity(multixacts(1_000.0 * MILLION - 1.0, Some(500.0 * MILLION))), None);
    assert_eq!(severity(multixacts(1_000.0 * MILLION, Some(500.0 * MILLION))), Some(Severity::Medium));

    let judged = |fixture: ScanFixture| {
        let fixture = fixture.admit();
        findings(&fixture, &XidAgeDiagnosis::bind(fixture.contributed(Vec::new())))
    };
    let unread_limit = |age: f64| healthy().setting(DATABASE_FROZEN_XID_AGE, &age.to_string());
    let transactions =
        |age: f64, freeze_max_age: &str| judged(unread_limit(age).setting("autovacuum_freeze_max_age", freeze_max_age));
    assert_reports("xid-age:orders", Severity::High, transactions(2_000.0 * MILLION, "200000000"));
    assert_eq!(severity(transactions(500.0 * MILLION - 1.0, "200000000")), None);
    assert_eq!(severity(transactions(500.0 * MILLION, "200000000")), Some(Severity::Medium));
    assert_eq!(severity(transactions(1_000.0 * MILLION - 1.0, "500000000")), None);
    assert_eq!(severity(transactions(1_200.0 * MILLION, "200000000")), Some(Severity::High));

    // The limit may be above an age that is only dangerous past it.
    assert_eq!(severity(judged(unread_limit(500.0 * MILLION - 1.0))), None);
    assert_eq!(severity(judged(unread_limit(500.0 * MILLION))), Some(Severity::Low));
    assert_eq!(severity(judged(unread_limit(1_200.0 * MILLION - 1.0))), Some(Severity::Low));
    assert_eq!(severity(judged(unread_limit(1_200.0 * MILLION))), Some(Severity::High));

    // Nobody read the database's own age, so its oldest table's counts.
    let oldest_table = || {
        healthy()
            .table("orders", |table| table.xid_age = Some(500.0 * MILLION))
            .setting("autovacuum_freeze_max_age", "200000000")
    };
    let [of_the_table] = judged(oldest_table()).try_into().unwrap();
    assert_eq!(of_the_table.severity, Severity::Medium);
    let said = "The oldest unfrozen transaction ID in the tables of this database is in app.orders. It was 500.0M transactions old when Culprit read them (Sun 12:00 UTC).";
    assert!(of_the_table.summary.starts_with(said), "{}", of_the_table.summary);
    // The oldest can be a table that the list doesn't have, like one of the server's own.
    let older_than_the_list = oldest_table().setting(DATABASE_FROZEN_XID_AGE, &(1_200.0 * MILLION).to_string());
    assert_eq!(severity(judged(older_than_the_list)), Some(Severity::High));
}

/// The age of a healthy database goes up until VACUUM has gone through its oldest table, and then it falls.
#[test]
fn an_age_that_no_vacuum_stops_says_when_the_ids_run_out() {
    let now = UtcHour::containing(&healthy().admit().base().fields().taken_at);
    let after_two_weeks = |limit: &str, age_of: fn(i64) -> f64| {
        let level = |days: i64| EarlierLevel {
            at: now.earlier(days * 24),
            last: age_of(days) * MILLION,
            highest: age_of(days) * MILLION,
        };
        let limit = CauseSubject::Limit { limit: limit.into(), of: None };
        let levels = [(limit, (1..=14).map(level).collect())];
        EarlierLevels::new(now, levels.into())
    };
    let transactions = |age_of: fn(i64) -> f64| {
        let fixture = healthy()
            .setting(DATABASE_FROZEN_XID_AGE, &(age_of(0) * MILLION).to_string())
            .setting("autovacuum_freeze_max_age", "200000000")
            .admit()
            .with_earlier_levels(after_two_weeks("transaction-ids", age_of));
        findings(&fixture, &XidAgeDiagnosis::bind(fixture.contributed(Vec::new())))
    };
    let multixacts = |age_of: fn(i64) -> f64| {
        let fixture = healthy().admit().with_earlier_levels(after_two_weeks("multixact-ids", age_of));
        let age = |subject, age| AgeReading { subject, age, freeze_max_age: Some(400.0 * MILLION) };
        let ages = vec![age("shop", age_of(0) * MILLION), age("app.customers", 1.0)];
        findings(&fixture, &MultixactAgeDiagnosis::bind(fixture.contributed(ages)))
    };
    // 60 million a day, from 160 to one billion.
    let without_vacuum = |days_ago: i64| 1_000.0 - 60.0 * days_ago as f64;
    for (check, title) in [
        (transactions(without_vacuum), "Transaction IDs run out in about 17 days"),
        (multixacts(without_vacuum), "MultiXact IDs run out in about 17 days"),
    ] {
        let [found] = check.try_into().unwrap();
        assert_eq!(found.title, title);
        assert!(matches!(found.facts.outlook, Some(Outlook::ReachesLimit { .. })), "{:?}", found.facts.outlook);
        assert!(found.summary.contains("nothing is left in about 17 days"), "{}", found.summary);
    }
    // The same number of transactions, and VACUUM comes to the oldest table every third day.
    let with_vacuum = |days_ago: i64| 200.0 + 60.0 * ((14 - days_ago) % 3) as f64;
    assert!(transactions(with_vacuum).is_empty());
    assert!(multixacts(with_vacuum).is_empty());
    let slow = |days_ago: i64| 300.0 - 10.0 * days_ago as f64;
    assert!(transactions(slow).is_empty(), "that takes half a year");
}

#[test]
fn tables_that_vacuum_leaves_dead_rows_in_report() {
    let dead_rows_past = |scale_factor: &str, rows, dead, options: &[&str]| {
        let fixture = healthy()
            .table("orders", |table| {
                (table.rows, table.dead_rows) = (Some(rows), Some(dead));
                storage(table).options = options.iter().map(|&option| option.into()).collect();
            })
            .setting("autovacuum_vacuum_scale_factor", scale_factor)
            .setting("autovacuum_vacuum_threshold", "50")
            .admit();
        findings(&fixture, &DeadRowsDiagnosis::bind(fixture.contributed(Vec::new())))
    };
    let dead_rows = |rows, dead, options: &[&str]| dead_rows_past("0.2", rows, dead, options);
    assert_reports("dead-rows:app.orders", Severity::Medium, dead_rows(MILLION, 2.0 * MILLION, &[]));

    assert_eq!(severity(dead_rows(MILLION, 400_099.0, &[])), None, "autovacuum starts at 200,050");
    assert_eq!(severity(dead_rows(MILLION, 400_100.0, &[])), Some(Severity::Low));
    assert_eq!(severity(dead_rows(MILLION, MILLION - 1.0, &[])), Some(Severity::Low));
    assert_eq!(severity(dead_rows(MILLION, MILLION, &[])), Some(Severity::Medium));
    assert_eq!(severity(dead_rows_past("0.5", MILLION, MILLION, &[])), None, "this server starts at 500,050");
    assert_eq!(severity(dead_rows(1_000.0, 9_999.0, &[])), None);
    assert_eq!(severity(dead_rows(1_000.0, 0.0, &["autovacuum_enabled=false"])), Some(Severity::Medium));
    assert_eq!(severity(dead_rows(100_000.0, 0.0, &["autovacuum_enabled=false"])), Some(Severity::High));
}

/// The collector's table capture and a scan whose storage read failed both count dead rows without the options.
#[test]
fn dead_rows_report_as_low_when_nobody_read_the_storage_options() {
    let scan = |options: Option<Vec<String>>| {
        healthy()
            .table("orders", |table| {
                (table.rows, table.dead_rows) = (Some(MILLION), Some(2.0 * MILLION));
                table.storage = options.map(|options| TableStorage { options, ..Default::default() });
            })
            .setting("autovacuum_vacuum_scale_factor", "0.2")
            .setting("autovacuum_vacuum_threshold", "50")
            .admit()
    };
    let judged = |fixture: &FixtureScan| findings(fixture, &DeadRowsDiagnosis::bind(fixture.contributed(Vec::new())));
    assert_eq!(severity(judged(&scan(Some(Vec::new())))), Some(Severity::Medium));
    assert_eq!(severity(judged(&scan(None))), Some(Severity::Low), "this table may allow more");
}

#[test]
fn a_setting_that_hides_time_reports() {
    let judged = |fixture: ScanFixture| {
        let fixture = fixture.admit();
        findings(&fixture, &PostgresConfigDiagnosis::bind(fixture.contributed(None)))
    };
    let untimed = |timing: &str| judged(healthy().setting("track_io_timing", timing).setting("jit", "on"));
    assert_reports("config:track_io_timing", Severity::Low, untimed("off"));
    assert_eq!(severity(untimed("on")), None);
}

#[test]
fn tables_that_waste_space_or_updates_report() {
    let empty_space = |bytes, of, dead_rows| {
        let fixture = healthy()
            .table("orders", |table| {
                (table.data_bytes, table.total_bytes, table.dead_rows) = (Some(of), Some(of), dead_rows);
                storage(table).bloat_bytes = Some(bytes);
            })
            .admit();
        findings(&fixture, &TableBloatDiagnosis::bind(fixture.contributed(Vec::new())))
    };
    assert_reports("table-bloat:app.orders", Severity::Medium, empty_space(4_096.0 * MB, 8_192.0 * MB, Some(0.0)));
    assert_eq!(severity(empty_space(100.0 * MB, 250.0 * MB, Some(0.0))), Some(Severity::Low));
    assert_eq!(severity(empty_space(100.0 * MB, 251.0 * MB, Some(0.0))), None);
    assert_eq!(severity(empty_space(99.0 * MB, 100.0 * MB, Some(0.0))), None);
    assert_eq!(severity(empty_space(1_024.0 * MB, 3_000.0 * MB, Some(0.0))), Some(Severity::Medium));
    assert_eq!(severity(empty_space(1_024.0 * MB, 3_000.0 * MB, None)), Some(Severity::Low), "VACUUM may be enough");

    let updates = |updates, hot, hours: Option<f64>| {
        let fixture = healthy()
            .table("orders", |table| {
                table.updates = Some(updates);
                storage(table).hot_updates = Some(hot);
                table.counted_from =
                    hours.and_then(|hours| counted_for(hours, ScanFixture::TAKEN_AT, CounterStart::StatisticsReset));
            })
            .index("orders", "ix_status", &["status"], |_| {})
            .admit();
        findings(&fixture, &HotUpdatesDiagnosis)
    };
    let ten_days = Some(ScanFixture::WINDOW_HOURS);
    assert_reports("hot-updates:app.orders", Severity::Medium, updates(100.0 * MILLION, 0.0, ten_days));
    assert_eq!(severity(updates(10_000.0, 4_999.0, ten_days)), Some(Severity::Low));
    assert_eq!(severity(updates(10_000.0, 5_000.0, ten_days)), None);
    assert_eq!(severity(updates(9_999.0, 0.0, ten_days)), None);
    assert_eq!(severity(updates(10.0 * MILLION - 1.0, 0.0, ten_days)), Some(Severity::Low));
    assert_eq!(severity(updates(10.0 * MILLION, 0.0, ten_days)), Some(Severity::Medium));
    assert_eq!(severity(updates(100.0 * MILLION, 0.0, None)), Some(Severity::Low), "over an unknown period");
}

#[test]
fn statements_that_plan_for_more_than_they_get_report() {
    let statement = |total_ms, costs: QueryCosts| {
        healthy()
            .query("q1", "SELECT sum(total) FROM app.orders", |query| {
                query.total_time_ms = total_ms;
                query.costs = Some(costs);
            })
            .admit()
    };
    let workers = |launched| {
        let counts = ParallelWorkerCounts { requested: Counter::new(1_000), launched: Counter::new(launched) };
        findings(&statement(1_000.0, counts.into()), &ParallelWorkerShortfallDiagnosis)
    };
    assert_reports("parallel-worker-shortfall:q1", Severity::Low, workers(0));
    assert_eq!(severity(workers(999)), Some(Severity::Low));
    assert_eq!(severity(workers(1_000)), None);

    let compiling = |jit_ms, total_ms| {
        findings(&statement(total_ms, QueryCosts { jit_ms: Some(jit_ms), ..Default::default() }), &JitOverheadDiagnosis)
    };
    assert_reports("jit-overhead:q1", Severity::Medium, compiling(6.0 * MILLION, 10.0 * MILLION));
    assert_eq!(severity(compiling(1_000.0, 4_000.0)), Some(Severity::Low));
    assert_eq!(severity(compiling(999.0, 999.0)), None);
    assert_eq!(severity(compiling(1_000.0, 4_001.0)), None);
    assert_eq!(severity(compiling(600_000.0, 1_200_000.0)), Some(Severity::Medium), "a minute a day");
    assert_eq!(severity(compiling(599_999.0, 1_000_000.0)), Some(Severity::Low));
    assert_eq!(severity(compiling(600_000.0, 1_200_001.0)), Some(Severity::Low));
}

/// The check that the host binds these findings to belongs to a package that this one can't see.
static UNUSED_INDEX: LazyLock<CheckDecl> = LazyLock::new(|| {
    let words = || CheckText { title: String::new(), description: String::new() };
    CheckDecl::new(SharedCheck::UnusedIndex, Category::Indexes, Responsibility::ItsSubject, &[], words)
});

#[test]
fn an_index_that_is_unfinished_gets_no_statement_that_drops_it() {
    let invalid = |state, watched_a_week| {
        let fixture = healthy()
            .table("orders", |_| {})
            .index("orders", "by_day", &["day"], |index| {
                (index.is_disabled, index.state, index.size_bytes) = (true, state, Some(8.0 * MB));
            })
            .admit();
        let facts = || IndexUse {
            catalog_available: true,
            watched_a_week,
            reading: ten_days(),
            covered_or_rebuilt: Vec::new(),
        };
        findings_prepared(&fixture, |fixture| {
            run(fixture, &InvalidIndexCheck::bind(fixture.base(), fixture.contributed(facts()), &UNUSED_INDEX))
        })
    };
    let (left, unseen) = (Some(IndexState::Invalid), Some(IndexState::MaybeBuilding));
    assert_reports("unused-index:invalid:app.orders.by_day", Severity::Low, invalid(left, true));
    assert_eq!(severity(invalid(left, false)), None);

    let [left, unseen] = [left, unseen].map(|state| invalid(state, true).remove(0));
    let sql = |finding: &Finding| finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_some();
    assert!(sql(&left) && !sql(&unseen), "a drop waits for the build, and then takes the new index");
    assert_eq!((left.confidence, unseen.confidence), (Confidence::High, Confidence::Medium));
    assert!(unseen.title.contains("may still be running"), "{}", unseen.title);
    let fix = &unseen.fix.as_ref().unwrap().summary;
    assert!(fix.contains("on the primary") && fix.contains("pg_read_all_stats"), "{fix}");
}

/// Nothing has failed, and the attached parts are in use. Whoever drops such an index loses them, too.
#[test]
fn an_index_that_some_partitions_lack_is_finished_and_not_dropped() {
    let two = MissingIndexParts {
        count: 2,
        listed: vec![no_part_on("events_1"), no_part_on("events_2")],
        ..MissingIndexParts::default()
    };
    let found = incomplete_index(two, false);
    let [finding] = &found[..] else { panic!("one finding, not {}", found.len()) };
    assert!(finding.title.contains("isn't complete"), "{}", finding.title);
    assert!(finding.summary.contains("2 partitions have no valid one: events_1 and events_2"), "{}", finding.summary);
    assert!(finding.facts.fix_kind.is_none(), "it is no drop");
    assert!(!finding.caveats.iter().any(|caveat| caveat.contains("to recreate")), "{:?}", finding.caveats);
    let (words, sql) = fix_of(finding);
    assert!(!sql.contains("DROP") && words.contains("Don't drop by_day"), "{words}\n{sql}");
    assert_eq!(sql.matches("CREATE INDEX CONCURRENTLY").count(), 2, "{sql}");
    assert_eq!(sql.matches("ALTER INDEX app.by_day ATTACH PARTITION").count(), 2, "{sql}");
}

/// The key of a partitioned table checks nothing where a partition has no part of it.
#[test]
fn a_key_that_some_partitions_lack_is_a_finding_too() {
    let key = || MissingIndexParts {
        count: 1,
        listed: vec![no_part_on("events_1")],
        of_a_constraint: true,
        ..MissingIndexParts::default()
    };
    let found = incomplete_index(key(), true);
    let [finding] = &found[..] else { panic!("one finding, not {}", found.len()) };
    assert!(finding.summary.contains("nothing keeps duplicates out"), "{}", finding.summary);
    let fix = finding.fix.as_ref().unwrap();
    assert!(fix.sql.is_none() && fix.summary.contains("Add the same constraint there"), "{}", fix.summary);
}

/// The server doesn't look by itself when the last part is good again.
#[test]
fn an_index_with_all_its_parts_is_no_failed_build() {
    let name = |name: &str| RelationName { schema: "app".into(), name: name.into() };
    let again = AttachedIndexPart { part: name("events_1_day"), part_of: name("by_day") };
    let found = incomplete_index(MissingIndexParts { attach_again: Some(again), ..Default::default() }, false);
    let [finding] = &found[..] else { panic!("one finding, not {}", found.len()) };
    assert!(finding.title.contains("has all its parts"), "{}", finding.title);
    let attach =
        "SET lock_timeout = '2s';\nALTER INDEX app.by_day ATTACH PARTITION app.events_1_day;\nRESET lock_timeout;";
    assert_eq!(fix_of(finding).1, attach);
}

/// Nobody can give a foreign table an index, and queries use the parts of the others.
#[test]
fn an_index_that_only_a_foreign_table_lacks_is_no_finding() {
    let foreign = Some(RelationName { schema: "app".into(), name: "events_far".into() });
    assert!(incomplete_index(MissingIndexParts { foreign, ..Default::default() }, false).is_empty());
}

/// It can be the index of the test before, which every query uses. The parts that it has go with it if somebody drops it.
#[test]
fn an_index_whose_missing_parts_nobody_read_is_never_dropped() {
    for unread in [None, Some(MissingIndexParts::default())] {
        let found = incomplete_index(unread, false);
        let [finding] = &found[..] else { panic!("one finding, not {}", found.len()) };
        assert_eq!((finding.severity, finding.confidence), (Severity::Low, Confidence::Medium));
        assert!(finding.title.contains("doesn't say what it lacks"), "{}", finding.title);
        let fix = finding.fix.as_ref().unwrap();
        assert!(fix.sql.is_none() && fix.summary.contains("Don't drop by_day"), "{}", fix.summary);
        assert!(!finding.caveats.iter().any(|caveat| caveat.contains("to recreate")), "{:?}", finding.caveats);
    }
}

fn no_part_on(table: &str) -> MissingIndexPart {
    MissingIndexPart {
        schema: "app".into(),
        table: table.into(),
        partition: PartitionKind::Table,
        part_of: PartOwner::Index(RelationName { schema: "app".into(), name: "by_day".into() }),
        present: None,
    }
}

fn fix_of(finding: &Finding) -> (&str, String) {
    let fix = finding.fix.as_ref().unwrap();
    let sql = fix.sql.as_ref().unwrap().render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar());
    (&fix.summary, sql.unwrap())
}

/// The server says so itself, so nobody has to watch it for a week first. Without its answer, it's any invalid index.
#[test]
fn an_index_that_some_partitions_lack_is_told_by_the_first_scan() {
    let one = || MissingIndexParts { count: 1, listed: vec![no_part_on("events_1")], ..MissingIndexParts::default() };
    let told = |missing, watched_a_week| watched_index(missing, false, watched_a_week).len();
    assert_eq!((told(Some(one()), false), told(Some(one()), true)), (1, 1));
    assert_eq!((told(None, false), told(None, true)), (0, 1));
}

fn incomplete_index(missing: impl Into<Option<MissingIndexParts>>, key: bool) -> Vec<Finding> {
    watched_index(missing.into(), key, true)
}

/// An index that is large enough to matter.
fn watched_index(missing: Option<MissingIndexParts>, key: bool, watched_a_week: bool) -> Vec<Finding> {
    let fixture = healthy()
        .table("events", |_| {})
        .index("events", "by_day", &["day"], |index| {
            (index.is_disabled, index.state) = (true, Some(IndexState::Incomplete));
            index.size_bytes = Some(2_048.0 * MB);
            (index.is_unique, index.is_primary_key) = (key, key);
            index.definition = Some("CREATE INDEX by_day ON ONLY app.events USING btree (day)".into());
            index.missing_parts = missing;
        })
        .admit()
        .with_policies(AnalysisPolicies::new([&crate::analysis_policy::ANALYSIS_POLICY]).unwrap());
    let facts =
        || IndexUse { catalog_available: true, watched_a_week, reading: ten_days(), covered_or_rebuilt: Vec::new() };
    findings_prepared(&fixture, |fixture| {
        run(fixture, &InvalidIndexCheck::bind(fixture.base(), fixture.contributed(facts()), &UNUSED_INDEX))
    })
}
