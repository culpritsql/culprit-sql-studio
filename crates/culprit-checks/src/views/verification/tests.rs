//! What a second scan can say about a finding: fixed, still there, or not known.
use super::*;
use crate::refine::test_support::{finding, subject};
use culprit_check_kit::own_history::PlanRecovery;
use culprit_model::{
    Capability, CheckId, LocalizedText,
    check_evidence::{CheckAssessment, CheckStatus},
    finding::{Category, CheckInfo, FindingFacts, FindingStatement, LockedCheck, QueryRef},
    refinement::{RefinementDecision, RefinementOutcome},
    reports::digest::PlanBaseline,
    time::ComparisonReason,
    workload::family::{FamilyBasis, StatementFamily, StatementId},
};

fn about_table(key: &str) -> Finding {
    let mut found = finding("a-check", key, Category::Indexes, subject(SubjectKind::Table, key));
    found.actionability = Actionability::NeedsAttention;
    found.impact.score = 10.0;
    found
}

fn about_statement(key: &str) -> Finding {
    let mut found = about_table(key);
    found.queries = vec![QueryRef { id: "q1".into(), plan_node: None, note: None }];
    found
}

fn scan(findings: &[Finding], history: bool) -> Scan<'_, FindingFacts> {
    Scan {
        id: "",
        taken_at: "2026-10-01T00:00:00Z",
        connection: "shop",
        findings: findings.iter().collect(),
        history: history.then_some(History::Window { hours: 24.0 }),
        no_workload: None,
        coverage: Coverage { locked: &[], assessments: &[], refinement: &[], profile: None },
    }
}

struct Pair {
    before: Vec<Finding>,
    after: Vec<Finding>,
    histories: [bool; 2],
    unlisted: [Vec<CheckAssessment>; 2],
    identity: Comparison,
    measurement: Comparison,
}

fn pair(before: &[Finding], after: &[Finding]) -> Pair {
    Pair {
        before: before.to_vec(),
        after: after.to_vec(),
        histories: [true, true],
        unlisted: Default::default(),
        identity: Comparison::Compatible,
        measurement: Comparison::Compatible,
    }
}

impl Pair {
    fn verify(&self, ids: &[&str], problem: Option<&str>) -> Verification {
        let ids: Vec<_> = ids.iter().map(|id| (*id).to_owned()).collect();
        let [mut before, mut after] =
            [(&self.before, 0), (&self.after, 1)].map(|(found, at)| scan(found, self.histories[at]));
        [before.coverage.assessments, after.coverage.assessments] =
            self.unlisted.each_ref().map(|list| list.as_slice());
        ReportPair { before, after, identity: self.identity.clone(), measurement: self.measurement.clone() }
            .verify(&ids, |_| problem.map(Into::into))
    }

    /// The status of the first finding, and its note.
    fn first(&self) -> (VerifyStatus, String) {
        let found = self.verify(&[], None).findings.remove(0);
        (found.status, found.note.as_deref().unwrap_or_default().to_owned())
    }

    fn new_ones(&self) -> Vec<String> {
        self.verify(&[], None).new_findings.into_iter().map(|found| found.id).collect()
    }
}

#[test]
fn a_finding_is_smaller_below_half_of_what_it_was() {
    let note = |before: f64, after: f64| {
        let scored = |score| {
            let mut found = about_table("orders");
            found.impact.score = score;
            found
        };
        let (status, note) = pair(&[scored(before)], &[scored(after)]).first();
        assert_eq!(status, VerifyStatus::StillPresent);
        note
    };
    assert!(note(10.0, 4.9).contains("Smaller than before"));
    assert_eq!(note(10.0, 5.0), "");
    assert_eq!(note(0.0, -1.0), "", "it had no weight to lose");
}

/// Runs from before the change still count, so a statement's finding says over what it was measured.
#[test]
fn a_statement_that_stays_says_what_it_was_measured_over() {
    let (_, note) = pair(&[about_statement("q")], &[about_statement("q")]).first();
    assert!(note.contains("measured over the last"), "{note}");
    let without = Pair { histories: [true, false], ..pair(&[about_statement("q")], &[about_statement("q")]) };
    assert_eq!(without.first(), (VerifyStatus::StillPresent, String::new()));
}

/// Two scans measured differently can't be compared, but only for what depends on the measurement.
#[test]
fn another_measurement_leaves_only_the_statements_unknown() {
    let measured = |finding: Finding, histories| Pair {
        histories,
        measurement: Comparison::Incompatible(ComparisonReason::DifferentPeriod),
        ..pair(std::slice::from_ref(&finding), &[])
    };
    let status = |pair: Pair| pair.first().0;
    assert_eq!(status(measured(about_statement("q"), [true, true])), VerifyStatus::Unknown);
    assert_eq!(status(measured(about_table("orders"), [true, true])), VerifyStatus::Fixed);
    assert_eq!(status(measured(about_statement("q"), [false, true])), VerifyStatus::Fixed);
    let mut subject_only = about_table("q1");
    subject_only.subject.kind = SubjectKind::Query;
    assert_eq!(status(measured(subject_only, [true, true])), VerifyStatus::Unknown);
    // The new scan's finding may be the only one of the two that names a statement.
    let mut named_since = measured(about_table("orders"), [true, true]);
    named_since.after = vec![about_statement("orders")];
    assert_eq!(status(named_since), VerifyStatus::Unknown);

    let mut elsewhere = pair(&[about_table("orders")], &[]);
    elsewhere.identity = Comparison::Incompatible(ComparisonReason::DifferentDatabase);
    assert_eq!(elsewhere.first().0, VerifyStatus::Unknown);
}

#[test]
fn a_finding_that_is_gone_is_fixed_only_when_its_evidence_was_read() {
    let gone = |finding: Finding, histories| Pair { histories, ..pair(&[finding], &[]) }.first();
    assert_eq!(gone(about_statement("q"), [true, true]).0, VerifyStatus::Fixed);
    let (status, note) = gone(about_statement("q"), [true, false]);
    assert_eq!(status, VerifyStatus::Unknown);
    assert!(note.contains("no query history"), "{note}");
    assert_eq!(gone(about_table("orders"), [true, false]).0, VerifyStatus::Fixed, "it needs no history");
    assert_eq!(gone(about_statement("q"), [false, false]).0, VerifyStatus::Fixed, "there was none before either");

    let mut counted = about_table("orders");
    counted.verification_basis = VerificationBasis::CounterChange;
    let (status, note) = gone(counted, [true, true]);
    assert_eq!(status, VerifyStatus::Unknown);
    assert!(note.contains("cumulative counters"), "{note}");

    let unread = pair(&[about_table("orders")], &[]).verify(&[], Some("Nobody looked."));
    assert_eq!(unread.findings[0].status, VerifyStatus::Unknown);
    assert!(unread.findings[0].note.as_ref().unwrap().ends_with("Nobody looked."));
}

/// A finding is new when both scans can be compared and it can be acted on.
#[test]
fn a_new_finding_is_one_the_earlier_scan_would_have_shown() {
    let (known, new) = (about_table("orders"), about_table("lines"));
    let id = |finding: &Finding| finding.id.to_string();
    let both = pair(std::slice::from_ref(&known), &[known.clone(), new.clone()]);
    assert_eq!(both.new_ones(), [id(&new)]);
    // One that was asked for is answered above, and isn't listed again as new.
    assert!(both.verify(&[new.id.as_str()], None).new_findings.is_empty());

    let compared = |identity: Comparison, measurement: Comparison| {
        let statement = about_statement("q");
        let pair = Pair { identity, measurement, ..pair(&[], &[new.clone(), statement.clone()]) };
        (pair.new_ones().contains(&id(&new)), pair.new_ones().contains(&id(&statement)))
    };
    let other = || Comparison::Incompatible(ComparisonReason::DifferentPeriod);
    assert_eq!(compared(Comparison::Compatible, Comparison::Compatible), (true, true));
    assert_eq!(compared(Comparison::Compatible, other()), (true, false));
    assert_eq!(compared(other(), Comparison::Compatible), (false, false));

    let mut information = new.clone();
    information.actionability = Actionability::Information;
    assert!(pair(&[], &[information]).new_ones().is_empty());
    assert!(pair(&[], &[new.clone(), new]).new_ones().is_empty(), "two findings share the name");
}

/// A report lists the worst cases of a check. One that lost its place to a worse case isn't fixed. One that climbs onto
/// the list isn't new, but the reader hasn't seen it yet.
/// In the first scan the statement stands out by its share of all time, and in the second one also by its waits for locks.
/// One finding speaks for both then. It isn't new, and the first one isn't fixed.
#[test]
fn a_statement_stays_one_finding_when_a_second_check_finds_it_later() {
    let found = |check: &str, id: &str, hash: &str| {
        let mut found = finding(check, id, Category::Queries, subject(SubjectKind::Query, id));
        found.actionability = Actionability::NeedsAttention;
        let statement = StatementFamily {
            id: StatementId::HashOnly { hash: hash.into(), schema: None },
            basis: FamilyBasis::QueryHashOnly,
            text_digest: None,
            differs_in: Default::default(),
            also_in_callers: false,
            members: vec![],
            omitted: None,
        };
        found.facts.recorded_statement = Some(Box::new(FindingStatement {
            statement,
            shares: vec![],
            over_day: vec![],
            call_pattern: None,
            omitted_plans: 0,
        }));
        found
    };
    let (share, heavy) = (found("work-share", "8", "0A"), found("heavy-query", "9", "0A"));
    for (before, after) in [(&share, &heavy), (&heavy, &share)] {
        let both = pair(std::slice::from_ref(before), std::slice::from_ref(after));
        assert_eq!(both.first().0, VerifyStatus::StillPresent);
        assert_eq!(both.new_ones(), Vec::<String>::new());
        let asked = both.verify(&[after.id.as_str()], None);
        assert_eq!(asked.findings[0].status, VerifyStatus::StillPresent, "it has another name in the first one");
    }
    let other = pair(&[share], &[found("heavy-query", "9", "0B")]);
    assert_eq!((other.first().0, other.new_ones().len()), (VerifyStatus::Fixed, 1));
}

#[test]
fn a_finding_that_a_full_list_left_out_is_still_there() {
    let known = about_table("orders");
    let left_out = || {
        vec![CheckAssessment {
            check: known.check.clone(),
            title: String::new(),
            status: CheckStatus::Findings,
            reason: None,
            reason_about: Vec::new(),
            assessed_queries: Vec::new(),
            unlisted: vec![known.id.clone()],
            limits: Vec::new(),
        }]
    };
    let dropped = Pair { unlisted: [Vec::new(), left_out()], ..pair(std::slice::from_ref(&known), &[]) };
    let (status, note) = dropped.first();
    assert_eq!(status, VerifyStatus::StillPresent);
    assert!(note.contains("no longer among the worst"), "{note}");

    let back = Pair { unlisted: [left_out(), Vec::new()], ..pair(&[], std::slice::from_ref(&known)) };
    assert!(back.new_ones().is_empty());
    let (status, note) = back.first();
    assert_eq!(status, VerifyStatus::StillPresent);
    assert!(note.contains("didn't list it"), "{note}");
}

/// Two findings under one name can't tell which of them is left.
#[test]
fn a_name_used_twice_decides_nothing() {
    let known = about_table("orders");
    let twice = [known.clone(), known.clone()];
    let status = |before: &[Finding], after: &[Finding]| {
        pair(before, after).verify(&[known.id.as_str()], None).findings[0].status
    };
    assert_eq!(status(&twice, &[]), VerifyStatus::Unknown);
    assert_eq!(status(&twice[..1], &twice), VerifyStatus::Unknown);
    assert_eq!(status(&twice[..1], &[]), VerifyStatus::Fixed);
}

const CHECK: &str = "plan-regression";

fn assessed(check: &str, status: CheckStatus, reason: Option<&str>, queries: &[&str]) -> CheckAssessment {
    CheckAssessment {
        check: CheckId::parse(check).unwrap(),
        title: String::new(),
        status,
        reason: reason.map(LocalizedText::engine),
        reason_about: Vec::new(),
        assessed_queries: queries.iter().map(|query| (*query).to_owned()).collect(),
        unlisted: Vec::new(),
        limits: Vec::new(),
    }
}

fn locked(check: &str) -> LockedCheck {
    LockedCheck {
        check: CheckInfo {
            id: CheckId::parse(check).unwrap(),
            title: String::new(),
            category: Category::Queries,
            engines: Vec::new(),
            requires: Vec::new(),
            description: String::new(),
        },
        missing: vec![Capability::QueryPlans],
    }
}

/// Why the absence of a finding of [`CHECK`] about `queries` proves nothing.
fn problem(
    locks: &[LockedCheck],
    assessments: &[CheckAssessment],
    refinement: &[RefinementDecision],
    queries: &[&str],
    baseline: bool,
) -> Option<String> {
    let coverage = Coverage { locked: locks, assessments, refinement, profile: None };
    let retained = PlanBaseline { query: "q1".into(), mean_ms: 1.0, observed_until: "2026-10-01T00:00:00Z".into() };
    coverage.finding_absence_problem("the-finding", CHECK, queries, baseline.then_some(&retained), |_| {
        PlanRecovery::Confirmed
    })
}

#[test]
fn a_check_that_couldnt_run_proves_nothing() {
    let clean = [assessed(CHECK, CheckStatus::Assessed, None, &[])];
    assert_eq!(problem(&[], &clean, &[], &["q1"], false), None);
    assert_eq!(problem(&[locked("another")], &clean, &[], &["q1"], false), None);
    assert_eq!(problem(&[locked(CHECK)], &clean, &[], &["q1"], false).as_deref(), Some("Needs Query plans."));
    let another = [assessed("another", CheckStatus::Assessed, None, &[])];
    assert!(problem(&[], &another, &[], &["q1"], false).unwrap().contains("was not run"));
}

/// A check that found something still missed part of its evidence when it gives a reason.
#[test]
fn findings_with_a_reason_dont_prove_that_another_is_gone() {
    let told = |reason| problem(&[], &[assessed(CHECK, CheckStatus::Findings, reason, &[])], &[], &["q1"], false);
    assert_eq!(told(None), None);
    assert_eq!(told(Some("Only a part.")).as_deref(), Some("Only a part."));
}

/// A check with part of its evidence still speaks for the statements that it did measure.
#[test]
fn a_partial_check_speaks_for_the_statements_it_measured() {
    let told = |assessed_queries: &[&str], queries: &[&str]| {
        let partial = [assessed(CHECK, CheckStatus::InsufficientEvidence, Some("Only a part."), assessed_queries)];
        problem(&[], &partial, &[], queries, false)
    };
    assert_eq!(told(&["q1", "q2"], &["q1"]), None);
    assert!(told(&["q1"], &["q1", "q3"]).unwrap().contains("was not measured"));
    assert_eq!(told(&[], &["q1"]).as_deref(), Some("Only a part."));
    assert_eq!(told(&["q1"], &[]).as_deref(), Some("Only a part."));
}

/// The baseline kept from an earlier scan stands in for the plan that left, and for nothing else.
#[test]
fn a_kept_baseline_replaces_only_the_missing_history() {
    let part = [assessed(CHECK, CheckStatus::InsufficientEvidence, Some("Only a part."), &[])];
    let failed = [assessed(CHECK, CheckStatus::Unavailable, None, &[])];
    let unassessed = |locks: &[LockedCheck], assessments: &[CheckAssessment], queries: &[&str]| {
        problem(locks, assessments, &[], queries, true).is_some_and(|why| why.contains("could not assess"))
    };
    assert_eq!(problem(&[], &part, &[], &["q1"], true), None);
    assert!(unassessed(&[], &part, &["q2"]), "it is another statement's baseline");
    assert!(unassessed(&[], &part, &["q1", "q2"]));
    assert!(unassessed(&[locked(CHECK)], &part, &["q1"]));
    assert!(!unassessed(&[locked("another")], &part, &["q1"]));
    assert!(unassessed(&[], &failed, &["q1"]));
    assert!(unassessed(&[], &[], &["q1"]));
}

#[test]
fn a_finding_taken_in_by_another_isnt_fixed() {
    let clean = [assessed(CHECK, CheckStatus::Assessed, None, &[])];
    let combined = |finding: &str, outcome: RefinementOutcome| {
        let decision = RefinementDecision {
            rule: "a-rule".into(),
            finding: finding.into(),
            outcome,
            queries: Vec::new(),
            tables: Vec::new(),
        };
        let kept = problem(&[], &clean, std::slice::from_ref(&decision), &["q1"], true);
        let plain = problem(&[], &clean, &[decision], &["q1"], false);
        assert_eq!(kept, plain);
        plain.is_some_and(|why| why.contains("combined with another observation"))
    };
    let taken = || RefinementOutcome::Absorbed { into: "another".into() };
    assert!(combined("the-finding", taken()));
    assert!(combined("the-finding", RefinementOutcome::Covered { by: vec!["another".into()] }));
    assert!(!combined("another-finding", taken()));
    assert!(!combined("the-finding", RefinementOutcome::HistoricalVerification));
}
