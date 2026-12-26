//! Which tables are read in full too often, and which statements are behind it.
use super::*;
use crate::tests::{COUNTS_ROWS_EXAMINED, prepared_scans};
use culprit_check_kit::test_support::{ScanFixture, findings_prepared, plan_of, profile::PROFILE, run, step};
use culprit_model::{
    Profile, SourceState,
    finding::Finding,
    plan::{NodeKind, PlanNode},
};

const TABLE_ROWS: f64 = 100_000.0;
const FILTERED: &str = "SELECT id FROM app.orders WHERE note LIKE '%x'";

/// `orders` has 100,000 rows and was read in full 10,000 times over ten days.
fn read_in_full(profile: &'static Profile) -> ScanFixture {
    ScanFixture::of(profile).table("orders", |table| {
        (table.rows, table.seq_scans) = (Some(TABLE_ROWS), Some(10_000.0));
        table.seq_rows_read = Some(10_000.0 * TABLE_ROWS);
    })
}

fn found(scan: ScanFixture) -> Vec<Finding> {
    findings_prepared(&scan.admit(), |fixture| run(fixture, &ScanHeavyCheck::bind(&prepared_scans(fixture))))
}

fn finding(scan: ScanFixture) -> Finding {
    let mut found = found(scan);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

fn plan(engine: culprit_model::EngineId, kind: NodeKind) -> culprit_model::plan::PortablePlan {
    plan_of(engine, step(kind, 1.0), "app", "orders")
}

#[test]
fn full_reads_are_the_lower_of_two_counts() {
    let measured = |rows, scans, scanned, days| full_scans_measured(rows, scans, scanned, days);
    let ten = Some(10.0);
    assert_eq!(measured(Some(50_000.0), Some(8.0), Some(500_000.0), ten), Some((8.0, 500_000.0, 10.0)));
    assert_eq!(measured(Some(50_000.0), Some(12.0), Some(500_000.0), ten), Some((10.0, 500_000.0, 10.0)));
    assert_eq!(measured(Some(50_000.0), None, Some(500_000.0), ten), Some((10.0, 500_000.0, 10.0)));
    assert_eq!(measured(Some(49_999.0), Some(8.0), Some(500_000.0), ten), None);
    assert_eq!(measured(None, Some(8.0), Some(500_000.0), ten), None);
    assert_eq!(measured(Some(50_000.0), Some(8.0), None, ten), None);
    assert_eq!(measured(Some(50_000.0), Some(8.0), Some(500_000.0), None), None);
}

#[test]
fn a_partition_is_judged_with_its_table() {
    assert_eq!(found(read_in_full(&PROFILE)).len(), 1);
    let partition = read_in_full(&PROFILE).with(|fields| fields.tables[0].partition_of = Some("app.all".into()));
    assert!(found(partition).is_empty());
}

#[test]
fn a_filter_that_an_index_would_serve_has_its_own_finding() {
    let filtered = |filter: &str| found(read_in_full(&PROFILE).full_scan("q1", "orders", filter, |_| {})).len();
    assert_eq!(filtered("status = 'open'"), 0);
    assert_eq!(filtered("status <> 'open'"), 1);
}

/// The statements listed with the finding, and whether they are proven to be behind it.
#[test]
fn a_statement_is_listed_when_it_may_read_the_whole_table() {
    let listed = |text: &str, kind: Option<NodeKind>| {
        let scan = read_in_full(&PROFILE).query("q1", text, |query| {
            query.plan = kind.map(|kind| plan(culprit_check_kit::test_support::profile::ID, kind));
        });
        let finding = finding(scan);
        (finding.queries.len(), finding.confidence)
    };
    use Confidence::{Low, Medium};
    assert_eq!(listed(FILTERED, Some(NodeKind::Scan)), (1, Medium));
    assert_eq!(listed(FILTERED, Some(NodeKind::Seek)), (0, Low));
    assert_eq!(listed(FILTERED, None), (1, Low));
    for verb in ["UPDATE app.orders SET note = '' WHERE id = 1", "DELETE FROM app.orders WHERE id = 1"] {
        assert_eq!(listed(verb, None), (1, Low), "{verb}");
    }
    assert_eq!(listed("INSERT INTO app.orders (id) SELECT 1 WHERE 1 = 1", None), (0, Low));
    assert_eq!(listed("SELECT id FROM app.customers WHERE id = 1", None), (0, Low));
}

/// Where the engine counts the rows examined, a run's count says how the statement reached the table.
#[test]
fn rows_examined_say_how_a_statement_reads_the_table() {
    let examined = |rows: Option<f64>, text: &str| {
        let scan = read_in_full(&COUNTS_ROWS_EXAMINED).query("q1", text, |query| {
            (query.executions, query.logical_reads) = (10.0, rows.map(|rows| rows * 10.0));
        });
        let finding = finding(scan);
        (finding.queries.len(), finding.confidence)
    };
    use Confidence::{Low, Medium};
    assert_eq!(examined(Some(50_000.0), FILTERED), (1, Medium));
    assert_eq!(examined(Some(49_999.0), FILTERED), (1, Low), "it may read it in full");
    assert_eq!(examined(Some(10_000.0), FILTERED), (1, Low));
    assert_eq!(examined(Some(9_999.0), FILTERED), (0, Low), "it reaches the rows through an index");
    assert_eq!(examined(None, FILTERED), (1, Low));
    const JOIN: &str = "SELECT o.id FROM app.orders o JOIN app.customers c ON c.id = o.customer_id WHERE c.id = 1";
    assert_eq!(examined(Some(50_000.0), JOIN), (1, Low), "the rows may be the other table's");
}

#[test]
fn rows_examined_need_a_table_with_rows() {
    let fixture = read_in_full(&PROFILE)
        .query("q1", FILTERED, |query| (query.executions, query.logical_reads) = (10.0, Some(1.0e6)))
        .admit();
    let touch = QueryTouch { query: &fixture.base().queries()[0], access: TableAccess::Statement };
    assert_eq!(examined_reads_whole(&COUNTS_ROWS_EXAMINED, touch, TABLE_ROWS), Some(true));
    assert_eq!(examined_reads_whole(&COUNTS_ROWS_EXAMINED, touch, 0.0), None);
    assert_eq!(examined_reads_whole(&PROFILE, touch, TABLE_ROWS), None);
    let cut = QueryStat { text_is_cut: true, ..touch.query.clone() };
    let touch = QueryTouch { query: &cut, ..touch };
    assert_eq!(examined_reads_whole(&COUNTS_ROWS_EXAMINED, touch, TABLE_ROWS), None, "it can name more tables");
}

/// A report that wants every row isn't a missing index.
#[test]
fn reads_without_a_filter_are_on_purpose() {
    let every_row = |runs: f64, change: fn(ScanFixture) -> ScanFixture| {
        let scan = read_in_full(&PROFILE).query("all", "SELECT id FROM app.orders", |query| {
            query.executions = runs;
            query.plan = Some(plan(culprit_check_kit::test_support::profile::ID, NodeKind::Scan));
        });
        found(change(scan)).pop().map(|finding| finding.summary)
    };
    assert_eq!(every_row(10_000.0, |scan| scan), None, "they explain every full read");
    assert!(every_row(9_999.0, |scan| scan).unwrap().contains("on purpose"));
    assert!(every_row(10_000.0, |scan| scan.query("q1", FILTERED, |_| {})).unwrap().contains("on purpose"));
    let unplanned = |scan: ScanFixture| scan.workload(|workload| workload.queries[0].plan = None);
    assert!(every_row(10_000.0, unplanned).unwrap().contains("on purpose"), "nothing shows how it read them");
    let cut = |scan: ScanFixture| scan.workload(|workload| workload.queries[0].text_is_cut = true);
    let summary = every_row(10_000.0, cut).expect("its filter can be behind the cut");
    assert!(!summary.contains("on purpose"), "{summary}");
}

/// How the summary says that statements were shown to read the table.
#[test]
fn the_summary_says_how_the_reads_were_shown() {
    let summary = |plans: usize, counted: &[f64]| {
        let mut scan = read_in_full(&COUNTS_ROWS_EXAMINED);
        for at in 0..plans {
            scan = scan.query(&format!("plan{at}"), FILTERED, |query| {
                query.plan = Some(plan(culprit_check_kit::test_support::profile::ID, NodeKind::Scan));
            });
        }
        for (at, rows) in counted.iter().enumerate() {
            scan = scan.query(&format!("rows{at}"), FILTERED, |query| {
                (query.executions, query.logical_reads) = (10.0, Some(rows * 10.0));
            });
        }
        finding(scan).summary
    };
    assert!(summary(1, &[]).contains("(its plan scans it)"));
    assert!(summary(2, &[]).contains("(their plans scan it)"));
    assert!(summary(0, &[60_000.0]).contains("it examines 60K rows a run"));
    assert!(summary(0, &[60_000.0, 70_000.0]).contains("each examines half its rows or more"));
    assert!(summary(1, &[60_000.0]).contains("by their plans, or by the rows they examine"));
    assert!(summary(1, &[20_000.0]).contains("and 1 more without a captured"));
    assert!(summary(0, &[20_000.0]).contains("without a captured plan; explain it"));
    assert!(summary(0, &[1.0]).contains("reach it through an index"));
    assert!(summary(0, &[]).contains("None of the captured statements names it"));
}

/// A statement whose text the server hides from this login can be behind the full reads.
#[test]
fn statements_that_the_scan_could_not_read_are_not_ruled_out() {
    let summary = |state: SourceState, statement: Option<(&str, f64)>| {
        let mut scan = read_in_full(&COUNTS_ROWS_EXAMINED).source("workload", state);
        if let Some((text, rows)) = statement {
            scan = scan.query("q1", text, |query| {
                (query.executions, query.logical_reads) = (10.0, Some(rows * 10.0));
            });
        }
        finding(scan).summary
    };
    for (statement, all) in [(None, "names it"), (Some((FILTERED, 1.0)), "through an index")] {
        assert!(summary(SourceState::Collected, statement).contains(all));
        let partly = summary(SourceState::Partial, statement);
        assert!(partly.ends_with("but this scan couldn't read every statement."), "{partly}");
    }
}

#[test]
fn full_reads_are_said_as_counted_until_a_day_was_watched() {
    let hours = |hours: f64| {
        let scan = read_in_full(&PROFILE).pressure(|pressure| pressure.uptime_hours = Some(hours));
        let finding = finding(scan);
        let has =
            |key: &str| finding.metrics.iter().any(|metric| metric.key == format!("check.scan_heavy.metric.{key}"));
        ["full_reads_per_day", "rows_read_per_day", "full_reads", "rows_read"].map(has)
    };
    assert_eq!(hours(20.0), [true, true, false, false]);
    assert_eq!(hours(19.0), [false, false, true, true]);
}

/// Five statements are enough to look at.
#[test]
fn a_finding_lists_five_statements_and_says_what_to_check() {
    let listed = |statements: usize| {
        let scan =
            (0..statements).fold(read_in_full(&PROFILE), |scan, at| scan.query(&format!("q{at}"), FILTERED, |_| {}));
        let finding = finding(scan);
        (finding.queries.len(), finding.verify.len())
    };
    assert_eq!(listed(0), (0, 1));
    assert_eq!(listed(1), (1, 2));
    assert_eq!(listed(6), (5, 2));
}

/// The step's kind alone decides: a statement that also scans the table reads it in full.
#[test]
fn a_plan_with_a_scan_anywhere_reads_the_table_in_full() {
    let scan = read_in_full(&PROFILE).query("q1", FILTERED, |query| {
        let mut plan = plan(culprit_check_kit::test_support::profile::ID, NodeKind::Seek);
        let again = PlanNode { id: 2, kind: NodeKind::Scan, ..plan.root.clone() };
        plan.root.children = vec![again];
        query.plan = Some(plan);
    });
    assert_eq!(finding(scan).confidence, Confidence::Medium);
}
