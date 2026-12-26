//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, CheckText, SharedCheck,
    test_support::{
        FixtureScan, ScanFixture, assert_reports, checks_without_a_scan, findings, findings_prepared, run, severity,
    },
};
use culprit_model::{
    Counter, Finding, IndexState, Severity,
    catalog::{TableStat, TableStorage},
    finding::{Category, Confidence},
    resources::{SignalUnit, signal_id},
    workload::{ParallelWorkerCounts, QueryCosts},
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;

use crate::{
    checkpoint_pressure::CheckpointPressureDiagnosis,
    checks::config::PostgresConfigDiagnosis,
    dead_rows::DeadRowsDiagnosis,
    family::invalid_index::{InvalidIndexCheck, InvalidIndexFacts},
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
    ScanFixture::of(&culprit_postgres_portable::PROFILE)
}

fn storage(table: &mut TableStat) -> &mut TableStorage {
    table.storage.get_or_insert_default()
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(
        env!("CARGO_MANIFEST_DIR"),
        crate::PostgresCheck::ALL,
        &[SharedCheck::Config, SharedCheck::TableBloat],
    );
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
    let oldest_table = healthy()
        .table("orders", |table| table.xid_age = Some(500.0 * MILLION))
        .setting("autovacuum_freeze_max_age", "200000000");
    assert_eq!(severity(judged(oldest_table)), Some(Severity::Medium));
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

    let updates = |updates, hot, hours| {
        let fixture = healthy()
            .table("orders", |table| {
                table.updates = Some(updates);
                (storage(table).hot_updates, storage(table).counter_hours) = (Some(hot), hours);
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
fn an_index_that_may_be_building_gets_no_statement_that_drops_it() {
    let invalid = |state, watched_a_week| {
        let fixture = healthy()
            .table("orders", |_| {})
            .index("orders", "by_day", &["day"], |index| {
                (index.is_disabled, index.state, index.size_bytes) = (true, state, Some(8.0 * MB));
            })
            .admit();
        let facts = || InvalidIndexFacts {
            catalog_available: true,
            watched_a_week,
            rate_days: Some(10.0),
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
