//! What the findings tile counts, and what it says the first ones take.
use super::*;
use crate::refine::test_support::{finding, subject};
use culprit_check_kit::test_support::{FixtureScan, ScanFixture};
use culprit_model::{
    UtcInstant,
    finding::{Actionability, Category, QueryRef, SubjectKind},
    workload::{QueryTrend, Timeline, TimelineSource},
};

fn graded(key: &str, severity: Severity, queries: &[&str]) -> Finding {
    let mut finding = finding("a-check", key, Category::Queries, subject(SubjectKind::Database, "orders"));
    finding.severity = severity;
    finding.queries = queries.iter().map(|&id| QueryRef { id: id.into(), plan_node: None, note: None }).collect();
    finding
}

fn told(scan: &FixtureScan, found: &[Finding]) -> Tile {
    findings(scan.base().fields().workload.as_ref(), found)
}

/// A statement that took this many milliseconds, beside other work that makes it all a second.
fn taking(ms: f64) -> FixtureScan {
    ScanFixture::healthy().query("one", "SELECT 1", |query| query.total_time_ms = ms).other_work(1_000.0 - ms).admit()
}

#[test]
fn the_worst_finding_grades_the_tile() {
    let scan = taking(1.0);
    let status = |grades: &[Severity]| {
        let found: Vec<_> = grades.iter().map(|&grade| graded(&format!("{grade:?}"), grade, &[])).collect();
        told(&scan, &found).status
    };
    use Severity::{High, Low, Medium};
    assert_eq!(status(&[Low, Medium, High]), TileStatus::Bad);
    assert_eq!(status(&[Low, Medium]), TileStatus::Watch);
    assert_eq!(status(&[Low]), TileStatus::Info);
    assert_eq!(status(&[]), TileStatus::Good);
}

/// What the first findings take is said from a twentieth of the database's time.
#[test]
fn the_time_that_the_first_findings_take_is_said_when_it_matters() {
    let says = |ms: f64, grade: Severity| told(&taking(ms), &[graded("one", grade, &["one"])]).takeaway;
    assert!(says(50.0, Severity::High).contains("the top ones account for"));
    assert_eq!(says(49.0, Severity::High), "1 opportunity, 1 of them high.");
    assert_eq!(says(49.0, Severity::Medium), "1 opportunity, none of them high.");
    assert!(told(&taking(50.0), &[]).takeaway.starts_with("Nothing stands out over"));
}

/// Two statements measured in Culprit's own scans have a share together, and no amount.
#[test]
fn a_share_without_an_amount_says_how_many_findings_it_is_of() {
    let over_scans = |time: f64| {
        let trend = QueryTrend { time_ms: vec![Some(time)], executions: vec![Some(10.0)], ..Default::default() };
        let measured = |id: &str| (id.to_owned(), trend.clone());
        let mut scan = ScanFixture::healthy();
        for (id, trend) in [measured("one"), measured("two")] {
            scan = scan.query(&id, "SELECT 1", |query| query.trend = Some(trend));
        }
        scan.workload(|workload| {
            workload.windowed = false;
            workload.timeline = Some(Timeline {
                source: TimelineSource::Scans,
                starts: vec!["2026-10-10T12:00:00Z".into()],
                end: ScanFixture::TAKEN_AT.into(),
                time_ms: vec![Some(1_000.0)],
                executions: vec![Some(100.0)],
                unknown: None,
            });
        })
        .admit()
    };
    let both = [graded("both", Severity::Low, &["one", "two"])];
    let each = [graded("one", Severity::Low, &["one"]), graded("two", Severity::Low, &["two"])];
    assert!(told(&over_scans(25.0), &both).takeaway.contains("the top one accounts for 5%"));
    assert!(told(&over_scans(25.0), &each).takeaway.contains("the top 2 account for 5%"));
    assert_eq!(told(&over_scans(24.0), &both).takeaway, "1 opportunity, none of them high.");
}

#[test]
fn what_needs_no_change_is_counted_apart() {
    let scan = taking(1.0);
    let metrics = |found: &[Finding]| {
        let tile = told(&scan, found);
        tile.metrics.into_iter().skip(3).map(|metric| (metric.key, metric.value)).collect::<Vec<_>>()
    };
    let context = Finding { actionability: Actionability::Information, ..graded("context", Severity::Low, &[]) };
    fn stopped(queries: &[&str]) -> Finding {
        Finding { inactive: true, ..graded("stopped", Severity::Low, queries) }
    }
    assert_eq!(metrics(&[]), []);
    assert_eq!(metrics(&[context]), [("context".to_owned(), Some(1.0))]);
    assert_eq!(metrics(&[stopped(&["one"])]), [("stopped".to_owned(), Some(1.0))]);

    let detail = |queries: &[&[&str]]| {
        let found: Vec<_> = queries.iter().map(|queries| stopped(queries)).collect();
        told(&scan, &found).detail.unwrap()
    };
    assert!(detail(&[&["one"]]).contains("about a query that"));
    assert!(detail(&[&["one"], &["one"]]).contains("about a query that"), "both are about the same one");
    assert!(detail(&[&[]]).contains("about a query that"));
    assert!(detail(&[&["one"], &["two"]]).contains("about queries that"));
    assert!(detail(&[&["one"], &[]]).contains("about queries that"));
}

/// A statement last seen by the first scan may have stopped long before it.
#[test]
fn a_statement_that_only_the_first_scan_saw_may_have_stopped_before_it() {
    let scan = ScanFixture::healthy()
        .workload(|workload| {
            workload.windowed = false;
            workload.timeline = Some(Timeline {
                source: TimelineSource::Scans,
                starts: vec!["2026-10-10T12:00:00Z".into()],
                end: ScanFixture::TAKEN_AT.into(),
                time_ms: vec![Some(1_000.0)],
                executions: vec![Some(100.0)],
                unknown: None,
            });
        })
        .admit();
    let detail = |last: &str| {
        let last_seen = Some(UtcInstant::parse(last).unwrap());
        let found = Finding { inactive: true, last_seen, ..graded("stopped", Severity::Low, &["one"]) };
        told(&scan, &[found]).detail.unwrap()
    };
    assert!(detail("2026-10-10T12:00:00Z").contains("since Culprit's first scan"));
    assert!(!detail("2026-10-10T13:00:00Z").contains("since Culprit's first scan"));
}
