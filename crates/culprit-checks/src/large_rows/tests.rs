use culprit_check_kit::{
    Check,
    engine_policy::EngineAnalysisPolicy,
    test_support::{ScanFixture, profile::PROFILE},
};
use culprit_model::{
    catalog::TableStorage,
    finding::Finding,
    profile::{CatalogProfile, ReportingProfile},
};

use super::*;

/// A 1 GB table of 32 KB documents.
fn documents() -> ScanFixture {
    ScanFixture::healthy().table("documents", |table| {
        table.rows = Some(32.0 * 1024.0);
        table.data_bytes = Some(GB);
        table.in_row_bytes = Some(0.1 * GB);
        table.lob_bytes = Some(0.9 * GB);
    })
}

fn severity(fixture: ScanFixture, readers: usize) -> Severity {
    let finding = finding(fixture);
    assert_eq!(finding.queries.len(), readers);
    finding.severity
}

fn finding(fixture: ScanFixture) -> Finding {
    let fixture = fixture.admit();
    let check = LargeRowsDiagnosis::bind(fixture.origin(), fixture.plans(), fixture.policies());
    let findings = culprit_check_kit::test_support::findings(&fixture, &check);
    let Ok([finding]) = <[_; 1]>::try_from(findings) else { panic!("one table has one finding") };
    finding
}

/// One statement read whole rows `runs` times in `hours`.
fn read(runs: f64, hours: f64) -> Severity {
    let read = documents().query("read", "SELECT body FROM app.documents WHERE id = 7", |query| {
        query.executions = runs;
        query.rows = Some(query.executions);
        query.logical_reads = Some(query.executions * 60.0);
    });
    severity(read.workload(|workload| workload.window_hours = Some(hours)), 1)
}

/// The table was `then` gigabytes in a scan `hours` before this one.
fn grew(then: f64, hours: f64) -> Severity {
    severity(since(documents(), then, hours), 0)
}

/// The same documents in half a gigabyte, which was `then` a day before.
fn half_grew(then: f64) -> Severity {
    let half = documents().with(|fields| {
        let table = &mut fields.tables[0];
        table.rows = table.rows.map(|rows| rows / 2.0);
        table.data_bytes = Some(0.5 * GB);
        table.in_row_bytes = Some(0.05 * GB);
        table.lob_bytes = Some(0.45 * GB);
    });
    severity(since(half, then, 24.0), 0)
}

fn since(scan: ScanFixture, then: f64, hours: f64) -> ScanFixture {
    let taken_at = format::epoch_seconds(ScanFixture::TAKEN_AT).unwrap() - hours * 3_600.0;
    let before = SizeBaseline {
        taken_at: format::iso_from_epoch(taken_at),
        tables: [("app.documents".to_owned(), then * GB)].into(),
        reference: None,
    };
    scan.with(|fields| fields.sizes_before = Some(before))
}

#[test]
fn a_thousand_whole_row_runs_a_day_make_a_table_worse() {
    assert_eq!(read(9_990.0, 240.0), Severity::Low);
    assert_eq!(read(10_000.0, 240.0), Severity::Medium);
    // Up to a day, a thousand runs are enough. In two they are half as many a day.
    assert_eq!(read(1_000.0, 0.5), Severity::Medium);
    assert_eq!(read(999.0, 0.5), Severity::Low);
    assert_eq!(read(1_999.0, 48.0), Severity::Low);
    assert_eq!(read(2_000.0, 48.0), Severity::Medium);
}

#[test]
fn a_table_that_grows_a_tenth_a_day_is_worse() {
    assert_eq!(grew(0.91, 24.0), Severity::Low);
    assert_eq!(grew(0.89, 24.0), Severity::Medium);
    assert_eq!(grew(0.79, 48.0), Severity::Medium);
    assert_eq!(grew(0.81, 48.0), Severity::Low);
    // Under an hour apart, two sizes say nothing about a day.
    assert_eq!(grew(0.5, 0.9), Severity::Low);
    // Half a gigabyte grows by a tenth sooner than by the hundred megabytes a day that matter.
    assert_eq!(half_grew(0.41), Severity::Low);
    assert_eq!(half_grew(0.4), Severity::Medium);
}

#[test]
fn growth_is_said_per_day_only_after_most_of_one() {
    let summary = |hours: f64| finding(since(documents(), 0.5, hours)).summary;
    assert!(summary(20.0).contains(" a day."), "{}", summary(20.0));
    assert!(summary(19.0).contains(" in the 19 hours since "), "{}", summary(19.0));
}

/// Pages of an index or of small rows say nothing about the documents.
#[test]
fn a_statement_reads_whole_rows_from_fifty_pages_and_sixteen_a_row() {
    let reads = |pages: f64, rows: f64, readers: usize| {
        let scan = documents().query("read", "SELECT body FROM app.documents WHERE id = 7", |query| {
            query.rows = Some(query.executions * rows);
            query.logical_reads = Some(query.executions * pages);
        });
        severity(scan, readers)
    };
    reads(50.0, 1.0, 1);
    reads(49.0, 1.0, 0);
    reads(160.0, 10.0, 1);
    reads(159.0, 10.0, 0);
}

/// A profile whose `blob` columns hold large values.
static HOLDS_BLOBS: Profile = Profile {
    catalog: &CatalogProfile { is_large_value_column_type: |name| name == "blob", ..*PROFILE.catalog },
    ..PROFILE
};

/// Runs the check once: a missing size or row count is estimated, and these scans lie between the two answers.
fn reported(fixture: ScanFixture) -> Vec<Finding> {
    let fixture = fixture.admit();
    let check = LargeRowsDiagnosis::bind(fixture.origin(), fixture.plans(), fixture.policies());
    check.run(&fixture.scan()).unwrap().listed
}

fn changed(change: impl FnOnce(&mut TableStat)) -> ScanFixture {
    documents().with(|fields| change(&mut fields.tables[0]))
}

/// `runs` runs of a statement that reads `pages` pages in each.
fn reads(scan: ScanFixture, id: &str, text: &str, runs: f64, pages: f64) -> ScanFixture {
    scan.query(id, text, |query| {
        query.executions = runs;
        query.rows = Some(runs);
        query.logical_reads = Some(runs * pages);
    })
}

const READS_ONE: &str = "SELECT body FROM app.documents WHERE id = 7";

#[test]
fn rows_of_sixteen_kilobytes_that_are_half_large_values_are_large_rows() {
    let found = |change: fn(&mut TableStat)| reported(changed(change)).len();
    // A gigabyte in 65,536 rows is exactly 16 KB a row.
    assert_eq!(found(|table| table.rows = Some(65_536.0)), 1);
    assert_eq!(found(|table| table.rows = Some(65_537.0)), 0);
    // Dead row versions hold their part of it, too.
    assert_eq!(found(|table| table.dead_rows = Some(32_768.0)), 1);
    assert_eq!(found(|table| table.dead_rows = Some(32_769.0)), 0);
    let split = |in_row: f64, large: f64| {
        reported(changed(|table| {
            table.in_row_bytes = Some(in_row * GB);
            table.lob_bytes = Some(large * GB);
        }))
        .len()
    };
    assert_eq!(split(0.5, 0.5), 1);
    assert_eq!(split(0.51, 0.49), 0);
    // Rows that overflow their page are kept apart like large values.
    assert_eq!(
        found(|table| {
            table.in_row_bytes = Some(0.5 * GB);
            table.lob_bytes = Some(0.25 * GB);
            table.overflow_bytes = Some(0.25 * GB);
        }),
        1
    );
}

/// An engine that has no own way to store them gets the shared advice alone.
#[test]
fn the_engine_says_how_to_keep_large_values_in_less_room() {
    static STORES: EngineAnalysisPolicy = EngineAnalysisPolicy {
        large_value_storage: Some(culprit_model::catalog_key!("check.large_rows.verify.smaller_values")),
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    static SILENT: EngineAnalysisPolicy = EngineAnalysisPolicy::default_for(PROFILE.id);
    let fix = |owner| {
        let fixture = documents().admit().with_policies(AnalysisPolicies::new([owner]).unwrap());
        let check = LargeRowsDiagnosis::bind(fixture.origin(), fixture.plans(), fixture.policies());
        check.run(&fixture.scan()).unwrap().listed.remove(0).fix.unwrap().summary
    };
    let shared = t!("check.large_rows.fix.read_columns");
    assert_eq!(fix(&SILENT), shared);
    assert_eq!(fix(&STORES), format!("{shared} {}", t!("check.large_rows.verify.smaller_values")));
}

#[test]
fn a_table_is_worth_a_finding_from_a_quarter_of_a_gigabyte() {
    let sized = |megabytes: f64| {
        reported(changed(|table| {
            table.rows = Some(1_000.0);
            table.in_row_bytes = Some(0.0);
            table.lob_bytes = Some(megabytes * MB);
        }))
        .len()
    };
    assert_eq!(sized(256.0), 1);
    assert_eq!(sized(255.0), 0);
}

#[test]
fn a_table_whose_large_values_were_not_measured_is_not_judged() {
    let found = |change: fn(&mut TableStat)| reported(changed(change)).len();
    assert_eq!(found(|table| table.lob_bytes = None), 0);
    // Without the in-row part, the table's own data stands for all of it.
    assert_eq!(found(|table| table.in_row_bytes = None), 1);
    assert_eq!(
        found(|table| {
            table.in_row_bytes = None;
            table.data_bytes = None;
        }),
        0
    );
    assert_eq!(found(|table| table.rows = None), 0);
    assert_eq!(found(|table| table.rows = Some(0.0)), 0);
    assert_eq!(found(|table| table.rows = Some(1.0)), 1);
}

/// A statistics reset starts the live rows again from zero, and the planner's count stays.
#[test]
fn the_larger_of_both_row_counts_says_how_big_a_row_is() {
    let rows = |live: Option<f64>, planner: f64| {
        let found = reported(changed(|table| {
            table.rows = live;
            table.storage = Some(TableStorage { planner_rows: Some(planner), ..Default::default() });
        }));
        found.first().map(|finding| finding.facts.large_rows.as_ref().unwrap().rows)
    };
    assert_eq!(rows(Some(10.0), 20_000.0), Some(20_000.0));
    assert_eq!(rows(Some(30_000.0), 20_000.0), Some(30_000.0));
    assert_eq!(rows(None, 20_000.0), Some(20_000.0));
    assert_eq!(rows(Some(10.0), 1_000_000.0), None);
}

#[test]
fn a_statement_reads_the_table_only_where_its_pages_say_so() {
    let readers = |scan: ScanFixture| finding(scan).queries.iter().map(|query| query.id.clone()).collect::<Vec<_>>();
    assert_eq!(readers(reads(documents(), "twice", READS_ONE, 2.0, 60.0)), ["twice"]);
    assert_eq!(readers(reads(documents(), "once", READS_ONE, 1.0, 60.0)), [""; 0]);
    assert_eq!(readers(documents().query("unread", READS_ONE, |query| query.logical_reads = None)), [""; 0]);
    // Another table's large reads aren't this one's.
    assert_eq!(readers(reads(documents(), "other", "SELECT body FROM app.pages WHERE id = 7", 9.0, 60.0)), [""; 0]);
    // A scan of the 13,107 pages the rows themselves take reads no large value.
    let pages = |pages: f64| readers(reads(documents(), "scan", READS_ONE, 9.0, pages)).len();
    assert_eq!(pages(6_550.0), 1);
    assert_eq!(pages(6_554.0), 0);
    assert_eq!(pages(15_728.0), 0);
    assert_eq!(pages(15_730.0), 1);
}

#[test]
fn the_five_statements_that_read_the_most_are_listed() {
    let scan = (1..=6).fold(documents(), |scan, n| reads(scan, &format!("q{n}"), READS_ONE, 10.0 * f64::from(n), 60.0));
    let listed: Vec<_> = finding(scan).queries.into_iter().map(|query| query.id).collect();
    assert_eq!(listed, ["q6", "q5", "q4", "q3", "q2"]);
}

#[test]
fn ten_gigabytes_are_worse_and_worse_still_when_they_are_read_often() {
    let sized = |gigabytes: f64| {
        changed(|table| {
            table.in_row_bytes = Some(0.1 * GB);
            table.lob_bytes = Some((gigabytes - 0.1) * GB);
        })
    };
    assert_eq!(severity(sized(9.9), 0), Severity::Low);
    assert_eq!(severity(sized(10.1), 0), Severity::Medium);
    assert_eq!(severity(reads(sized(10.1), "hot", READS_ONE, 10_000.0, 60.0), 1), Severity::High);
}

#[test]
fn growth_is_said_as_far_as_it_was_measured() {
    let said = |then: f64, hours: f64| finding(since(documents(), then, hours));
    let grown = |finding: &Finding| finding.metrics.iter().any(|metric| metric.is("check.large_rows.metric.growth"));
    let megabytes = |megabytes: f64| 1.0 - megabytes / 1024.0;

    let day = said(megabytes(2.0), 24.0);
    assert!(day.summary.contains("It grew by") && day.summary.contains(" a day."), "{}", day.summary);
    assert!(grown(&day));
    let hours = said(megabytes(2.0), 5.0);
    assert!(hours.summary.contains("It grew by") && !hours.summary.contains(" a day."), "{}", hours.summary);
    assert!(!grown(&hours));
    let same = said(megabytes(0.5), 24.0);
    assert!(same.summary.contains("It hasn't grown"), "{}", same.summary);
    assert!(!grown(&same));
    let less = said(megabytes(-2.0), 24.0);
    assert!(less.summary.contains("smaller than at the scan"), "{}", less.summary);
    assert!(!grown(&less));
    let hardly_less = said(megabytes(-0.5), 24.0);
    assert!(hardly_less.summary.contains("It hasn't grown"), "{}", hardly_less.summary);
    // Less than an hour apart, or without an earlier scan, nothing is said about growth.
    for unmeasured in [said(0.5, 0.9), finding(documents())] {
        assert!(!unmeasured.summary.contains("the scan "), "{}", unmeasured.summary);
        assert!(!grown(&unmeasured));
    }
}

#[test]
fn dead_versions_are_said_from_a_fifth_of_the_rows() {
    let said = |dead: f64| {
        finding(changed(|table| {
            table.rows = Some(8_000.0);
            table.dead_rows = Some(dead);
        }))
        .summary
        .contains("not yet vacuumed")
    };
    assert!(said(2_000.0));
    assert!(!said(1_999.0));
}

#[test]
fn the_columns_that_can_hold_large_values_are_named_in_their_order() {
    let summary = |blobs: usize| {
        let scan = ScanFixture::of(&HOLDS_BLOBS)
            .with(|fields| fields.tables = documents().admit().base().fields().tables.clone())
            .column("documents", "id", "bigint")
            .column("pages", "elsewhere", "blob");
        finding((1..=blobs).fold(scan, |scan, n| scan.column("documents", &format!("part{n}"), "blob"))).summary
    };
    let without = summary(0);
    assert!(!without.contains("can hold them"), "{without}");
    let one = summary(1);
    assert!(one.contains("the column that can hold them: part1)"), "{one}");
    let two = summary(2);
    assert!(two.contains("(columns that can hold them: part1 and part2)"), "{two}");
    let six = summary(6);
    assert!(six.contains("part6)") && !six.contains(" more)"), "{six}");
    let seven = summary(7);
    assert!(seven.contains("part1, part2, part3, part4, part5, part6 and 1 more)"), "{seven}");
}

#[test]
fn the_summary_says_what_the_statements_below_do() {
    const CHANGES: &str = "UPDATE app.documents SET body = 'x' WHERE id = 7";
    let said = |texts: &[&str]| {
        let scan = texts
            .iter()
            .enumerate()
            .fold(documents(), |scan, (n, text)| reads(scan, &format!("q{n}"), text, 9.0, 60.0));
        finding(scan).summary
    };
    let expect = |texts: &[&str], words: &str| assert!(said(texts).contains(words), "{}", said(texts));
    expect(&[READS_ONE], "The statement below reads them ");
    expect(&[READS_ONE, READS_ONE], "The 2 statements below read them ");
    expect(&[CHANGES], "The statement below writes them ");
    expect(&[CHANGES, CHANGES], "The 2 statements below write them ");
    expect(&[CHANGES, READS_ONE], "The 2 statements below read or write them ");
    expect(&[READS_ONE], "going through about 60 pages (480 KB) a run");
    assert!(!said(&[]).contains("below"));
}

#[test]
fn a_page_is_as_large_as_its_engine_says() {
    static LARGER_PAGES: Profile =
        Profile { reporting: &ReportingProfile { page_size_kb: Some(16), ..*PROFILE.reporting }, ..PROFILE };
    let scan = ScanFixture::of(&LARGER_PAGES)
        .with(|fields| fields.tables = documents().admit().base().fields().tables.clone());
    let said = finding(reads(scan, "q", READS_ONE, 9.0, 60.0)).summary;
    assert!(said.contains("going through about 60 pages (960 KB) a run"), "{said}");
}

#[test]
fn running_totals_and_missing_runs_change_how_the_fix_is_checked() {
    let checked = |scan: ScanFixture| {
        let finding = finding(scan);
        (finding.verify[0].clone(), finding.facts.advice.running_totals_explained)
    };
    let (without, explained) = checked(documents());
    assert!(without.contains("Record representative runs"), "{without}");
    assert!(!explained);
    let (window, explained) = checked(reads(documents(), "q", READS_ONE, 9.0, 60.0));
    assert!(window.contains("windows before and after the change"), "{window}");
    assert!(!explained);
    let totals = reads(documents(), "q", READS_ONE, 9.0, 60.0).workload(|workload| workload.windowed = false);
    let (totals, explained) = checked(totals);
    assert!(totals.contains("the changed statements") && !totals.contains("windows before"), "{totals}");
    assert!(explained);
    let (nothing, explained) = checked(documents().workload(|workload| workload.windowed = false));
    assert!(nothing.contains("Record representative runs"), "{nothing}");
    assert!(!explained);
}

#[test]
fn the_five_worst_tables_are_reported_worst_first() {
    let scan = (1..=6).fold(ScanFixture::healthy(), |scan, n| {
        scan.table(&format!("documents{n}"), |table| {
            table.rows = Some(1_000.0);
            table.in_row_bytes = Some(0.0);
            table.lob_bytes = Some(if n == 6 { 11.0 * GB } else { GB });
        })
    });
    let found = reported(scan);
    assert_eq!(found.len(), 5);
    assert_eq!(found[0].severity, Severity::Medium);
    assert_eq!(found[0].facts.catalog_refs.len(), 1);
    assert!(found[0].title.contains("documents6"), "{}", found[0].title);
    assert!(found[1..].iter().all(|finding| finding.severity == Severity::Low));
}
