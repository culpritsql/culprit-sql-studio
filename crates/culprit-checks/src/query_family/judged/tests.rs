use super::*;
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::workload::family::RecordedWork;

fn scan() -> ScanFixture {
    let took = |ms: f64| move |query: &mut QueryStat| query.total_time_ms = ms;
    let work = |ms: f64| RecordedWork { calls: 1_000.0, elapsed_ms: Some(ms), ..RecordedWork::nothing() };
    ScanFixture::healthy()
        .query("a", "SELECT 1", took(10.0))
        .query("other", "SELECT 2", took(20.0))
        .query("b", "SELECT 1", took(30.0))
        .recorded_statement("0A", &[("a", work(10.0)), ("b", work(30.0))])
        .recorded_statement("0B", &[("not in the report", work(5.0))])
}

fn said(scan: ScanFixture) -> Vec<(usize, Vec<String>, f64, bool)> {
    let fixture = scan.admit();
    let workload = fixture.base().fields().workload.as_ref().unwrap();
    judged(workload, workload.queries.iter().enumerate())
        .iter()
        .map(|one| {
            let ids = one.queries.iter().map(|query| query.id.clone()).collect();
            (one.position, ids, one.time_ms(), one.family.is_some())
        })
        .collect()
}

#[test]
fn queries_that_are_one_statement_are_judged_once_with_all_their_work() {
    assert_eq!(said(scan()), [(2, vec!["a".into(), "b".into()], 40.0, true), (1, vec!["other".into()], 20.0, false)]);
}

#[test]
fn the_same_hash_without_a_text_is_no_proof() {
    let unproven = scan().workload(|workload| {
        let family = &mut workload.contributors.as_mut().unwrap().statements[0];
        (family.basis, family.text_digest) = (FamilyBasis::QueryHashOnly, None);
    });
    let alone = |at, id: &str, ms| (at, vec![id.to_owned()], ms, false);
    assert_eq!(said(unproven), [alone(0, "a", 10.0), alone(1, "other", 20.0), alone(2, "b", 30.0)]);
}

#[test]
fn a_part_that_is_not_known_leaves_the_total_unknown() {
    let fixture = scan().workload(|workload| workload.queries[0].cpu_time_ms = Some(4.0)).admit();
    let workload = fixture.base().fields().workload.as_ref().unwrap();
    let statements = judged(workload, workload.queries.iter().enumerate());
    assert_eq!(statements[0].total(|query| query.cpu_time_ms), None);
    assert_eq!(statements[0].total(|query| Some(query.executions)), Some(2_000.0));
    assert!(statements[0].is_several() && !statements[1].is_several());
}
