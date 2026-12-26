//! What a statement's log consists of, and the advice that follows from it.
use super::*;
use crate::tests::admitted_catalog;
use culprit_check_kit::{
    engine_policy::EngineAnalysisPolicy,
    query_health::StatementPolicy,
    test_support::{ScanFixture, findings_prepared, profile::PROFILE, run},
};
use culprit_model::{
    Profile,
    catalog::Setting,
    finding::Finding,
    profile::{CatalogProfile, ReportingProfile, StatementMetricValues},
    workload::QueryCosts,
};

/// An engine that logs a whole page at the first change after a checkpoint.
static WRITES_AHEAD: Profile = Profile {
    reporting: &ReportingProfile {
        statement_metrics: StatementMetricValues { log: WriteLog::Wal, ..PROFILE.reporting.statement_metrics },
        ..*PROFILE.reporting
    },
    catalog: &CatalogProfile {
        change_setting: |_, name, _| SettingChange { how: t!("common.cleanup_holder.session", name = name), sql: None },
        ..*PROFILE.catalog
    },
    ..PROFILE
};

const UPDATE: &str = "UPDATE app.orders SET state = 1 WHERE customer_id = 7";
const HALF_IN_PAGES: f64 = 10.0 * GB / 8_192.0;

type Compression = fn(&[Setting]) -> Option<ImageCompression>;
const OFF: Compression = |_| Some(ImageCompression::Disabled { setting: "page_compression" });
const ON: Compression = |_| Some(ImageCompression::Enabled);
const UNREAD: Compression = |_| None;

/// A statement that wrote 20 GB of log in the fixture's ten days.
fn wrote(text: &str, pages: f64) -> ScanFixture {
    wrote_on(&WRITES_AHEAD, text, pages)
}

fn wrote_on(profile: &'static Profile, text: &str, pages: f64) -> ScanFixture {
    ScanFixture::of(profile).query("import", text, |query| {
        query.costs = Some(QueryCosts {
            log_bytes: Some(20.0 * GB),
            log_share: Some(0.6),
            log_full_pages: Some(pages),
            ..Default::default()
        });
    })
}

fn found(scan: ScanFixture, compression: Compression) -> Vec<Finding> {
    let owner = EngineAnalysisPolicy {
        statements: StatementPolicy { image_compression: compression, ..StatementPolicy::EMPTY },
        large_value_storage: Some(culprit_model::catalog_key!("check.large_rows.verify.smaller_values")),
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    let policies = AnalysisPolicies::new([&*Box::leak(Box::new(owner))]).unwrap();
    let fixture = scan.admit().with_policies(policies);
    findings_prepared(&fixture, |fixture| {
        let catalog = admitted_catalog(fixture, 10.0);
        run(fixture, &LogVolumeDiagnosis::bind(fixture.policies(), fixture.plans(), catalog))
    })
}

fn finding(scan: ScanFixture, compression: Compression) -> Finding {
    found(scan, compression).remove(0)
}

fn advice_of(scan: ScanFixture, compression: Compression) -> String {
    finding(scan, compression).fix.unwrap().summary
}

/// Whole pages count from half of the log. How much of it they are is only known when they aren't compressed.
#[test]
fn whole_pages_are_named_from_half_of_the_log() {
    let half = t!("check.log_volume.summary.images_share", share = format::percent(0.5), page = "8.0 KB");
    let counted = t!("check.log_volume.summary.images", count = format::count(HALF_IN_PAGES));
    let compressed = t!("check.log_volume.summary.images_compressed", count = format::count(HALF_IN_PAGES));
    let says = |profile: &'static Profile, pages: f64, compression: Compression| {
        let summary = finding(wrote_on(profile, UPDATE, pages), compression).summary;
        [&half, &counted, &compressed].map(|text| summary.contains(text.as_str()))
    };
    assert_eq!(says(&WRITES_AHEAD, HALF_IN_PAGES, OFF), [true, false, false]);
    assert_eq!(says(&WRITES_AHEAD, HALF_IN_PAGES, UNREAD), [false, true, false]);
    assert_eq!(says(&WRITES_AHEAD, HALF_IN_PAGES, ON), [false, false, true]);
    let fewer = finding(wrote(UPDATE, HALF_IN_PAGES - 1.0), OFF).summary;
    assert!(!fewer.contains("full-page"), "{fewer}");
    let other_log = finding(wrote_on(&PROFILE, UPDATE, HALF_IN_PAGES), OFF).summary;
    assert!(!other_log.contains("full-page"), "{other_log}");
}

#[test]
fn a_whole_page_is_as_large_as_its_engine_says() {
    static LARGER_PAGES: Profile = Profile {
        reporting: &ReportingProfile { page_size_kb: Some(16), ..*WRITES_AHEAD.reporting },
        catalog: WRITES_AHEAD.catalog,
        ..PROFILE
    };
    let said = finding(wrote_on(&LARGER_PAGES, UPDATE, HALF_IN_PAGES), OFF).summary;
    assert!(said.contains("Up to 100% of it") && said.contains("16.0 KB at most"), "{said}");
}

#[test]
fn compression_is_advised_where_whole_pages_dominate_and_it_is_off() {
    let fix = |pages, compression| advice_of(wrote(UPDATE, pages), compression);
    assert!(fix(HALF_IN_PAGES, OFF).contains("session page_compression"));
    let unknown = t!("check.log_volume.fix.images_unknown");
    assert!(fix(HALF_IN_PAGES - 1.0, OFF).contains(&unknown));
    assert!(fix(HALF_IN_PAGES, UNREAD).contains(&unknown));
    assert!(fix(HALF_IN_PAGES, ON).contains(&t!("check.log_volume.fix.images_compressed")));
}

/// An insert logs what it adds. Any other write may log more than it changes.
#[test]
fn an_insert_and_an_update_have_their_own_advice() {
    let fix = |text| advice_of(wrote_on(&PROFILE, text, 0.0), UNREAD);
    let insert = t!("check.log_volume.fix.insert", log = "transaction_log");
    assert_eq!(fix("INSERT INTO app.orders (state) VALUES (1)"), insert);
    assert_eq!(fix(UPDATE), t!("check.log_volume.fix.rewrite"));
}

/// Batching can't shrink large values: their log is the data itself.
#[test]
fn a_table_of_large_values_is_named_before_its_log() {
    let scan = wrote(UPDATE, HALF_IN_PAGES).table("orders", |table| {
        (table.rows, table.data_bytes) = (Some(1_000.0), Some(32_768_000.0));
        (table.in_row_bytes, table.lob_bytes) = (Some(3_276_800.0), Some(29_491_200.0));
    });
    let fix = advice_of(scan, OFF);
    let large = t!(
        "check.log_volume.fix.large_values",
        table = "orders",
        average = format::bytes(32_768.0),
        share = share_words(0.9),
        log = "wal"
    );
    // Then how this engine keeps them in less room.
    let storage = t!("check.large_rows.verify.smaller_values");
    assert!(fix.starts_with(&format!("{large} {storage}")), "{fix}");
}

#[test]
fn log_a_row_needs_rows_and_a_share_needs_to_be_one() {
    let observed =
        |rows, share| Contribution::observed(8_192.0, rows, share).map(|found| (found.share(), found.per_row()));
    assert_eq!(observed(Some(2.0), Some(1.0)), Some((Some(1.0), Some(4_096.0))));
    assert_eq!(observed(Some(0.0), Some(0.0)), Some((Some(0.0), None)));
    assert_eq!(observed(None, Some(0.5)), Some((Some(0.5), None)));
    assert_eq!(observed(Some(f64::INFINITY), None), None);
    assert_eq!(observed(Some(2.0), Some(1.1)), Some((None, Some(4_096.0))));
    assert_eq!(observed(None, None), None);
}

/// The title names the wide rows from the size at which they are heavy.
#[test]
fn a_title_names_the_share_until_the_rows_are_heavy() {
    let title = |row_bytes: f64| {
        let scan = wrote(UPDATE, 0.0).workload(|workload| workload.queries[0].rows = Some(20.0 * GB / row_bytes));
        finding(scan, UNREAD).title
    };
    assert!(title(4_095.0).contains(&format::percent(0.6)), "{}", title(4_095.0));
    assert!(title(4_096.0).contains(&format::bytes(4_096.0)), "{}", title(4_096.0));
}

#[test]
fn the_proof_is_counted_over_the_window_or_between_scans() {
    let verify = |windowed: bool, rows: Option<f64>| {
        let scan = wrote(UPDATE, 0.0).workload(|workload| {
            workload.windowed = windowed;
            workload.queries[0].rows = rows;
        });
        finding(scan, UNREAD).verify.remove(0)
    };
    assert_eq!(verify(true, None), t!("check.log_volume.verify.rescan_bytes", log = "wal"));
    assert_eq!(verify(true, Some(1_000.0)), t!("check.log_volume.verify.rescan", log = "wal"));
    let (bytes, rows) = (verify(false, None), verify(false, Some(1_000.0)));
    assert!(bytes.contains(&format::bytes(20.0 * GB)) && rows.contains(&format::bytes(20.0 * GB)), "{bytes} | {rows}");
    assert_ne!(bytes, rows);
}

#[test]
fn a_write_that_stopped_is_told_in_the_past() {
    let title = |last_seen: &str| {
        let scan = wrote(UPDATE, 0.0).workload(|workload| workload.queries[0].last_seen = Some(last_seen.into()));
        finding(scan, UNREAD).title
    };
    let (now, then) = (title(ScanFixture::TAKEN_AT), title("2026-10-08T12:00:00Z"));
    assert!(now.contains(" writes ") && then.contains(" wrote "), "{now} | {then}");
}
