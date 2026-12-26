//! A statement that its source recorded under several IDs is judged as one.
use culprit_model::workload::family::{FamilyDifference, RecordedWork};

use super::*;

fn work(calls: f64, elapsed_ms: f64) -> RecordedWork {
    RecordedWork { calls, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() }
}

fn ran(runs: f64, total_ms: f64) -> impl FnOnce(&mut QueryStat) {
    move |query| {
        (query.executions, query.total_time_ms, query.mean_time_ms) = (runs, total_ms, total_ms / runs);
    }
}

/// Its two IDs have 4% and 3% of the time.
fn two_ids() -> ScanFixture {
    both_with(|scan, hash, members| {
        scan.recorded_family(hash, members, |family| family.differs_in = [FamilyDifference::Object].into())
    })
}

fn both_with(record: impl FnOnce(ScanFixture, &str, &[(&str, RecordedWork)]) -> ScanFixture) -> ScanFixture {
    let scan = ScanFixture::of(&WEIGHS_PLANS)
        .query("small", READ, ran(1_000.0, 30_000.0))
        .query("large", READ, ran(500.0, 40_000.0))
        .query("small too", "SELECT 1", ran(10.0, 30_000.0))
        .other_work(900_000.0);
    record(scan, "0A", &[("small", work(1_000.0, 30_000.0)), ("large", work(500.0, 40_000.0))])
        .recorded_elsewhere(&work(10.0, 930_000.0))
}

fn found(scan: ScanFixture) -> Vec<culprit_model::finding::Finding> {
    let fixture = scan.admit();
    culprit_check_kit::test_support::findings_prepared(&fixture, |fixture| {
        let native = Native { policy: fixture.engine().plan_policy(), key_lookups: None };
        let catalog = admitted_catalog(fixture, 30.0);
        let check = HeavyDiagnosis::bind(fixture.plans(), catalog, Box::new(native), IntervalHistoryPolicy::NONE);
        culprit_check_kit::test_support::run(fixture, &check)
    })
}

#[test]
fn ids_that_are_too_small_alone_are_one_heavy_statement() {
    let findings = found(two_ids());
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_eq!(finding.id.as_str(), "heavy-query:large");
    assert_eq!(finding.impact.db_time_share, Some(0.07));
    let queries: Vec<_> = finding.queries.iter().map(|query| query.id.as_str()).collect();
    assert_eq!(queries, ["small", "large"]);
    assert_eq!(finding.facts.recorded_statement.as_ref().unwrap().statement.members.len(), 2);
    for said in ["150 times a day", "47 ms", "7%", "2 IDs", "the procedure that has it"] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
}

#[test]
fn the_same_ids_without_a_proof_stay_apart() {
    assert!(found(both_with(ScanFixture::recorded_hash)).is_empty(), "each ID has less than 5% of the time");
}

#[test]
fn one_id_reads_as_before_and_brings_what_the_source_recorded() {
    let one = one(READ, |_| {}).recorded_statement("0A", &[("q", work(1_000.0, 1_000.0))]);
    let alone = found(one.clone().workload(|workload| {
        workload.contributors = None;
        workload.queries[0].statement = None;
    }));
    let findings = found(one);
    assert_eq!(findings[0].title, alone[0].title);
    assert_eq!(findings[0].summary, alone[0].summary);
    assert!(findings[0].facts.recorded_statement.is_some() && alone[0].facts.recorded_statement.is_none());
}
