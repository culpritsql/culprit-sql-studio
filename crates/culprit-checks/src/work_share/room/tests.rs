use super::*;
use crate::work_share::WorkShareDiagnosis;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{
    NativePlanIdentity, WaitClass,
    finding::Finding,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{OmittedMembers, RecordedWork},
    },
};

/// Eight queries of one statement. The later ones waited longer for locks and took less time.
fn locked() -> Finding {
    let ids = ["1", "2", "3", "4", "5", "6", "7", "8"];
    let work = |at: usize| {
        let lock_ms = 1_000.0 * (at + 1) as f64;
        let waits = RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms)].into(), unassigned_ms: 0.0 };
        let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
        RecordedWork { calls: 10.0, elapsed_ms: Some(60_000.0 - lock_ms), totals, ..RecordedWork::nothing() }
    };
    let members: Vec<_> = ids.iter().enumerate().map(|(at, id)| (*id, work(at))).collect();
    let elsewhere = RecordedWork { elapsed_ms: Some(9_000_000.0), ..RecordedWork::nothing() };
    let scan = ScanFixture::healthy()
        .query("8", "UPDATE app.orders SET state = 1 WHERE id = 7", |_| {})
        .recorded_statement("0A", &members)
        .recorded_elsewhere(&elsewhere);
    findings(&scan.admit(), &WorkShareDiagnosis).remove(0)
}

fn recorded(finding: &Finding) -> &FindingStatement {
    finding.facts.recorded_statement.as_deref().unwrap()
}

fn ids(finding: &Finding) -> Vec<&str> {
    recorded(finding).statement.members.iter().map(|member| member.query.query_id.as_str()).collect()
}

fn with_plans(mut finding: Finding, plans: usize) -> Finding {
    for member in &mut finding.facts.recorded_statement.as_deref_mut().unwrap().statement.members {
        let plan = |at: usize| NativePlanIdentity {
            plan_id: at.to_string(),
            query: member.query.clone(),
            qualifiers: Default::default(),
        };
        member.plans = (0..plans).map(plan).collect();
    }
    finding
}

/// Both copies of the summary have to say the same.
fn summary(finding: &Finding) -> &str {
    assert_eq!(finding.facts.messages.summary.as_ref().unwrap().render(), finding.summary);
    &finding.summary
}

#[test]
fn a_finding_that_fits_stays_as_it_is() {
    let mut finding = with_plans(locked(), 3);
    let before = finding.clone();
    make_room(&mut finding, &|_| true);
    assert_eq!(finding, before);
}

#[test]
fn a_finding_without_room_lists_the_queries_that_did_most_of_its_work_and_says_how_many() {
    let mut finding = locked();
    let before = recorded(&finding).clone();
    assert_eq!(before.shares[0].measure, WorkMeasure::Wait { class: WaitClass::Lock });
    make_room(&mut finding, &|finding| recorded(finding).statement.members.len() <= 3);
    // The two with the most lock waits, and of these the one with more time first.
    assert_eq!(ids(&finding), ["7", "8"]);
    let after = recorded(&finding);
    assert_eq!(after.statement.omitted.as_ref().unwrap().members, 6);
    assert_eq!((after.statement.work(), &after.shares), (before.statement.work(), &before.shares));
    assert!(after.statement.is_valid());
    assert!(
        summary(&finding).ends_with("Only 2 of its 8 IDs are listed here, the ones that did most."),
        "{finding:#?}"
    );
}

#[test]
fn queries_that_were_not_listed_before_count_too() {
    let mut finding = locked();
    let statement = &mut finding.facts.recorded_statement.as_deref_mut().unwrap().statement;
    let period = statement.members[0].periods[0].clone();
    statement.omitted = Some(OmittedMembers { members: 24, periods: vec![period] });
    let work = statement.work();
    let mut whole = finding.clone();
    make_room(&mut whole, &|_| true);
    assert!(summary(&whole).ends_with("Only 8 of its 32 IDs are listed here, the ones that did most."), "{whole:#?}");
    make_room(&mut finding, &|finding| recorded(finding).statement.members.len() == 1);
    assert_eq!((ids(&finding), recorded(&finding).statement.work()), (vec!["8"], work));
    assert_eq!(recorded(&finding).statement.omitted.as_ref().unwrap().members, 31);
    assert!(summary(&finding).ends_with("Only 1 of its 32 IDs is listed here, the one that did most."), "{finding:#?}");
}

#[test]
fn plans_without_room_are_counted() {
    let mut finding = with_plans(locked(), 20);
    make_room(&mut finding, &|finding| {
        let statement = &recorded(finding).statement;
        statement.members.iter().map(|member| member.plans.len()).sum::<usize>() <= 16
    });
    let after = recorded(&finding);
    assert_eq!((ids(&finding).len(), after.statement.members[0].plans.len()), (4, 2));
    // Those of the four queries that aren't listed any more don't count.
    assert_eq!(after.omitted_plans, 4 * 18);
    assert!(summary(&finding).ends_with("72 plans of the listed IDs aren't named here."), "{finding:#?}");
}

#[test]
fn one_query_stays_when_nothing_fits() {
    let mut finding = with_plans(locked(), 3);
    make_room(&mut finding, &|_| false);
    let after = recorded(&finding);
    assert_eq!((ids(&finding), after.statement.members[0].plans.len(), after.omitted_plans), (vec!["8"], 0, 3));
    assert!(after.statement.is_valid() && !after.shares.is_empty());
}
