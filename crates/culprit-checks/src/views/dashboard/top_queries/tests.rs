//! What the tile about the busiest statements says for the shares they have.
use super::*;
use crate::views::dashboard::tests::Report;
use culprit_check_kit::test_support::ScanFixture;

/// Statements that took these shares of a hundred milliseconds.
fn shares(shares: &[f64]) -> ScanFixture {
    let scan = shares.iter().enumerate().fold(ScanFixture::healthy(), |scan, (at, &share)| {
        scan.query(&format!("q{at}"), "SELECT 1", |query| query.total_time_ms = share)
    });
    scan.workload(|workload| workload.total_time_ms = 100.0)
}

fn told(scan: ScanFixture) -> Tile {
    let report = Report { scan: scan.admit(), findings: Vec::new() };
    let workload = report.scan.base().fields().workload.as_ref();
    top_queries(&report.readings().queries(workload, true))
}

#[test]
fn the_takeaway_says_how_the_time_is_spread() {
    let said = |of: &[f64]| told(shares(of)).takeaway;
    assert!(said(&[30.0, 1.0]).starts_with("One query is 30% of database time"));
    assert!(said(&[29.0, 1.0]).starts_with("2 queries are 30%"));
    assert_eq!(said(&[25.0, 25.0, 10.0]), "Three queries make up 60% of database time.");
    assert!(said(&[25.0, 25.0, 9.0]).starts_with("3 queries are 59%"));
    assert!(said(&[10.0; 4]).starts_with("4 queries are 40%"));
    assert!(said(&[10.0; 5]).starts_with("Time is spread out"));
}

#[test]
fn a_statement_without_time_is_not_listed() {
    let listed = |of: &[f64]| told(shares(of)).items.len();
    assert_eq!([listed(&[1.0, 0.0]), listed(&[1.0; 6])], [1, 5]);
    assert!(told(shares(&[0.0])).takeaway.starts_with("No application queries ran"));
    let untimed = shares(&[1.0]).workload(|workload| workload.total_time_ms = 0.0);
    assert!(told(untimed).takeaway.starts_with("No application queries ran"));
}

/// The same statements, of which some haven't run for two days.
fn with_stopped(of: &[f64], stopped: &[&str]) -> Tile {
    told(shares(of).with(|fields| {
        for query in &mut fields.workload.as_mut().unwrap().queries {
            let runs = !stopped.contains(&query.id.as_str());
            query.last_seen = Some(if runs { ScanFixture::TAKEN_AT } else { "2026-10-08T12:00:00Z" }.into());
        }
    }))
}

#[test]
fn a_stopped_statement_comes_last_however_much_time_it_took() {
    let tile = with_stopped(&[50.0, 20.0], &["q0"]);
    assert_eq!(tile.items.iter().map(|item| item.id.as_str()).collect::<Vec<_>>(), ["q1", "q0"]);
    assert!(tile.takeaway.starts_with("2 queries are 70%"), "two statements are never three: {}", tile.takeaway);
}

#[test]
fn statements_that_stopped_are_counted() {
    let detail = |stopped: &[&str]| with_stopped(&[20.0, 10.0], stopped).detail.unwrap();
    assert!(!detail(&[]).contains("stopped"));
    assert!(detail(&["q1"]).contains("1 of these stopped"));
    assert!(detail(&["q0", "q1"]).contains("All of these stopped"));

    let once = shares(&[20.0, 10.0]).with(|fields| {
        let query = &mut fields.workload.as_mut().unwrap().queries[1];
        (query.executions, query.last_seen) = (1.0, Some("2026-10-08T12:00:00Z".into()));
    });
    let tile = told(once);
    assert!(!tile.detail.unwrap().contains("stopped"), "a statement that ran once didn't stop");
    assert!(tile.items[1].label.ends_with("(ran once)"));
}
