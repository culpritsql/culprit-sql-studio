//! What changes about a finding whose statements stopped, ran once or read a table that is gone.
use super::{
    super::test_support::*, Change, Decision, MAX_REFINE_SQL_BYTES, Policy, decide as decide_in,
    recommends_unfiltered_index_in,
};
use crate::refine::RefinePolicy::Lifecycle as Rule;
use culprit_model::{
    Fix, PlanRelationName, Severity, SqlIdent, WorkloadKind,
    finding::{
        Actionability, Category, Finding, FindingRole, FixActionKind, IndexAdviceRole, NothingToCheck, QueryRef,
        SubjectKind,
    },
    refinement::{FixWithholdingBasis, HistoryBasis, RefinementOutcome},
    t,
};

fn decide(policy: Policy, s: &Snapshot, findings: &[Finding]) -> Vec<Decision> {
    with_context(s, |cx| decide_in(policy, cx, findings))
}

fn relation(name: &str) -> Option<PlanRelationName> {
    let mut parts = name.rsplit('.').map(|part| SqlIdent::new(part).unwrap());
    Some(PlanRelationName { relation: parts.next()?, schema: parts.next(), catalog: parts.next() })
}

/// The first statement last ran two days before the end of a four-day window.
fn scenario() -> (Snapshot, Finding) {
    let mut s = snapshot();
    let w = s.workload.as_mut().unwrap();
    w.window_hours = Some(96.0);
    w.window_end = Some("2026-10-20T00:00:00Z".into());
    let q = &mut w.queries[0];
    q.first_seen = Some("2026-10-16T00:00:00Z".into());
    q.last_seen = Some("2026-10-18T00:00:00Z".into());
    let mut f = finding("acme.observation", "example", Category::Queries, subject(SubjectKind::Query, &q.id));
    f.queries = vec![QueryRef { id: q.id.clone(), plan_node: None, note: None }];
    f.severity = Severity::High;
    f.impact.score = 80.0;
    f.summary = "Original observation".into();
    f.fix = Some(Fix {
        summary: "Consider this candidate".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement("CREATE INDEX ix_items_state ON shop.items (state)")),
        cost: Some("Writes".into()),
    });
    (s, f)
}

#[test]
fn a_write_successor_requires_the_same_unambiguous_table_in_either_catalog_order() {
    let (mut snapshot, finding) = scenario();
    let mut table = snapshot.tables[0].clone();
    table.schema = "shop".into();
    table.name = "orders".into();
    let mut other = table.clone();
    other.schema = "archive".into();
    snapshot.tables = vec![table, other];
    let mut first = queries(&snapshot)[0].clone();
    first.plan = None;
    let mut next = first.clone();
    next.id = "successor".into();
    next.first_seen = Some("2026-10-18T12:00:00Z".into());
    next.last_seen = Some("2026-10-19T23:59:00Z".into());
    for (old, active, expected) in [
        ("orders", "shop.orders", None),
        ("shop.orders", "orders", None),
        ("shop.orders", "archive.orders", None),
        ("shop.orders", "shop.orders", Some("successor")),
    ] {
        first.text = format!("UPDATE {old} SET state = 1");
        next.text = format!("UPDATE {active} SET state = 2");
        snapshot.workload.as_mut().unwrap().queries = vec![first.clone(), next.clone()];
        for _ in 0..2 {
            let decisions = decide(Policy::Stopped, &snapshot, std::slice::from_ref(&finding));
            let name = decisions.iter().find_map(|decision| match &decision.change {
                Change::Stopped { successor, .. } => Some(successor.as_deref()),
                _ => None,
            });
            assert_eq!(name, Some(expected), "{old} -> {active}");
            snapshot.tables.reverse();
        }
    }
}

#[test]
fn only_a_proven_missing_local_relation_for_every_statement_can_withhold_a_fix() {
    let (mut snapshot, mut finding) = scenario();
    let withholds_fix = |snapshot: &Snapshot, finding: &Finding| {
        let mut selected = vec![finding.clone()];
        refine(Rule(Policy::Gone), snapshot, &mut selected);
        let gone = selected[0].facts.nothing_to_check == Some(NothingToCheck::Gone);
        assert_eq!(selected[0].fix.as_ref().unwrap().sql.is_none(), gone);
        gone
    };
    let mut first = queries(&snapshot)[0].clone();

    for (target, gone) in [
        ("shop.gone_table", true),
        ("\"orders\".\"shop\".\"gone_table\"", true),
        ("\"other\".\"shop\".\"gone_table\"", false),
        ("\"shop\".\"orders\"", false),
    ] {
        first.text = format!("UPDATE {target} SET x=1");
        snapshot.workload.as_mut().unwrap().queries = vec![first.clone()];
        assert_eq!(withholds_fix(&snapshot, &finding), gone, "{target}");
    }

    first.text = "UPDATE shop.gone_table SET x=1".into();
    let mut second = first.clone();
    second.id = "other".into();
    finding.queries.push(QueryRef { id: second.id.clone(), plan_node: None, note: None });
    for (statement, gone) in [("SELECT 1", false), ("UPDATE shop.another_old_table SET x=1", true)] {
        second.text = statement.into();
        snapshot.workload.as_mut().unwrap().queries = vec![first.clone(), second.clone()];
        assert_eq!(withholds_fix(&snapshot, &finding), gone, "{statement}");
    }

    let mut wire = plan("orders", |_| {});
    wire.root.kind = culprit_model::plan::NodeKind::Modify;
    wire.root.object = Some("shop.gone_table".into());
    wire.root.children.clear();
    for (relation, gone) in
        [(relation("shop.gone_table"), true), (relation("other.shop.gone_table"), false), (None, false)]
    {
        wire.root.names.relation = relation.clone();
        first.plan = Some(wire.clone());
        snapshot.workload.as_mut().unwrap().queries = vec![first.clone(), second.clone()];
        assert_eq!(withholds_fix(&snapshot, &finding), gone, "{relation:?}");
    }
}

#[test]
fn a_read_needs_the_local_identity_of_every_access_before_withholding_a_fix() {
    let (mut snapshot, finding) = scenario();
    let mut query = queries(&snapshot)[0].clone();

    query.text = "SELECT * FROM shop.old_table JOIN shop.older ON old_table.id=older.id".into();
    let mut wire = plan("orders", |_| {});
    wire.root.kind = culprit_model::plan::NodeKind::Scan;
    wire.root.object = Some("shop.old_table".into());
    wire.root.names.relation = relation("shop.old_table");
    wire.root.children.clear();
    let mut child = wire.root.clone();
    child.id += 1;
    child.object = Some("shop.older".into());
    for (relation, gone) in [
        (relation("shop.older"), true),
        (relation("shop.orders"), false),
        (relation("other.shop.older"), false),
        (None, false),
    ] {
        child.names.relation = relation.clone();
        wire.root.children = vec![child.clone()];
        query.plan = Some(wire.clone());
        snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
        let mut selected = vec![finding.clone()];
        refine(Rule(Policy::Gone), &snapshot, &mut selected);
        assert_eq!(selected[0].facts.nothing_to_check == Some(NothingToCheck::Gone), gone, "{relation:?}");
        assert_eq!(selected[0].fix.as_ref().unwrap().sql.is_none(), gone);
    }
}

#[test]
fn history_is_decided_and_applied_before_any_words_change() {
    let (s, f) = scenario();
    let mut findings = vec![f.clone()];
    let decisions = decide(Policy::Stopped, &s, &findings);
    assert!(decisions.iter().any(|d| matches!(d.change, Change::Stopped { seconds: 172800.0, .. })));
    for d in &decisions {
        d.apply_state(&mut findings[d.at]);
    }
    assert!(findings[0].inactive);
    assert_eq!((findings[0].severity, findings[0].impact.score), (Severity::Low, 20.0));
    assert_eq!(findings[0].summary, f.summary);
    assert_eq!(findings[0].fix, f.fix);
    assert!(findings[0].caveats.is_empty());
    for d in &decisions {
        with_context(&s, |cx| d.render(cx, &mut findings[d.at]));
    }
    assert!(findings[0].caveats[0].contains("has not run since"));
}

#[test]
fn prose_does_not_choose_lifecycle_or_index_eligibility() {
    let (mut s, mut f) = scenario();
    for policy in
        [Policy::Stopped, Policy::Once, Policy::Gone, Policy::Creation, Policy::Verification, Policy::IndexWork]
    {
        f.inactive = matches!(policy, Policy::Creation | Policy::Verification);
        s.workload.as_mut().unwrap().queries[0].executions = if matches!(policy, Policy::Once) { 1.0 } else { 100.0 };
        let expected = decide(policy, &s, &[f.clone()]);
        let mut rewritten = f.clone();
        rewritten.title = "Completely different title".into();
        rewritten.summary = "Until nobody knows. It also did something.".into();
        rewritten.caveats = vec!["A translated caveat".into()];
        rewritten.verify = vec!["Some other verification wording".into()];
        rewritten.fix.as_mut().unwrap().summary = "Another explanation of the same SQL".into();
        assert_eq!(expected, decide(policy, &s, &[rewritten]));
    }
}

// A check's own "nothing to check" step is kept by what it says, whatever language it is said in.
#[test]
fn a_checks_nothing_to_check_step_is_kept_in_another_language() {
    let (s, mut f) = scenario();
    f.inactive = true;
    let step = "Rien à vérifier, sauf si elles reviennent.".to_owned();
    assert!(!step.starts_with("Nothing to check"), "{step}");
    let mut kept = f.clone();
    kept.verify = vec![step.clone()];
    kept.facts.nothing_to_check = Some(NothingToCheck::UntilItReturns);
    let mut replaced = f.clone();
    replaced.verify = vec![t!("check.missing_index.verify.too_small", table = "orders", rows = "1M")];
    replaced.facts.nothing_to_check = Some(NothingToCheck::WhileSmall);
    let mut findings = vec![kept, replaced];
    refine(Rule(Policy::Verification), &s, &mut findings);
    assert_eq!(findings[0].verify, [step]);
    assert_eq!(findings[1].verify, [t!("refine.lifecycle.verify_if_it_runs_again")]);
    assert_eq!(findings[1].facts.nothing_to_check, Some(NothingToCheck::UntilItReturns));
}

#[test]
fn replacing_verification_retires_its_counter_explanation() {
    let (s, original) = scenario();
    for change in [Change::Gone, Change::IndexWork, Change::Verification] {
        let mut finding = original.clone();
        finding.facts.advice.running_totals_explained = true;
        let decision = Decision { at: 0, queries: vec![], tables: vec!["shop.orders".into()], change };
        decision.apply_state(&mut finding);
        with_context(&s, |cx| decision.render(cx, &mut finding));
        assert!(!finding.facts.advice.running_totals_explained);
    }
}

#[test]
fn missing_linked_queries_cannot_establish_history_for_the_whole_finding() {
    let (mut s, mut f) = scenario();
    f.queries.push(QueryRef { id: "not-in-the-scan".into(), plan_node: None, note: None });
    let mut findings = vec![f];
    let trace = refine(Rule(Policy::Stopped), &s, &mut findings);
    assert!(!findings[0].inactive);
    assert!(!trace.iter().any(|r| matches!(r.outcome, RefinementOutcome::Historical { .. })));
    assert!(trace.iter().any(|r|matches!(&r.outcome,RefinementOutcome::InsufficientEvidence {missing_queries} if missing_queries==&vec!["not-in-the-scan".to_string()])));
    s.workload.as_mut().unwrap().queries[0].executions = 1.0;
    refine(Rule(Policy::Once), &s, &mut findings);
    assert_ne!(findings[0].actionability, Actionability::History);
    assert_eq!(findings[0].impact.score, 80.0);
    s.tables.clear();
    refine(Rule(Policy::Gone), &s, &mut findings);
    assert!(findings[0].fix.as_ref().unwrap().sql.is_some());
}

#[test]
fn slow_log_decisions_distinguish_one_logged_run_from_one_execution() {
    let (mut s, f) = scenario();
    let w = s.workload.as_mut().unwrap();
    w.kind = Some(WorkloadKind::SlowLog);
    w.queries[0].executions = 1.0;
    let mut findings = vec![f];
    let stopped = refine(Rule(Policy::Stopped), &s, &mut findings);
    assert!(
        !stopped
            .iter()
            .any(|d| matches!(d.outcome, RefinementOutcome::Historical { basis: HistoryBasis::Stopped, .. }))
    );
    let trace = refine(Rule(Policy::Once), &s, &mut findings);
    assert!(matches!(
        trace[0].outcome,
        RefinementOutcome::Historical { basis: HistoryBasis::SingleLoggedExecution, .. }
    ));
    assert!(findings[0].caveats[0].contains("Other executions may be faster, filtered out or no longer retained"));
}

/// An index for a statement needs measured work behind it. A foreign key needs its index whatever its statements cost.
#[test]
fn an_index_is_offered_only_for_measured_work() {
    let (mut s, mut f) = scenario();
    let offered = |s: &Snapshot, f: &Finding| {
        let mut findings = vec![f.clone()];
        let trace = refine(Rule(Policy::IndexWork), s, &mut findings);
        let sql = findings[0].fix.as_ref().unwrap().sql.is_some();
        assert_eq!(sql, trace.is_empty());
        assert!(trace.iter().all(|decision| {
            decision.outcome == RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::InsufficientMeasuredWork }
        }));
        (sql, findings[0].severity)
    };
    query(&mut s, 0).last_seen = Some("2026-10-20T00:00:00Z".into());
    assert_eq!(offered(&s, &f), (true, Severity::High));
    query(&mut s, 0).total_time_ms = 1.0;
    query(&mut s, 0).mean_time_ms = 0.01;
    assert_eq!(offered(&s, &f), (false, Severity::Low));
    f.facts.refine_role = Some(FindingRole::UnindexedForeignKey);
    assert_eq!(offered(&s, &f), (true, Severity::High));
}

#[test]
fn stopped_statements_withhold_creation_but_keep_diagnostic_settings() {
    let (s, mut f) = scenario();
    f.inactive = true;
    let mut findings = vec![f];
    let trace = refine(Rule(Policy::Creation), &s, &mut findings);
    assert!(matches!(
        trace[0].outcome,
        RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::StatementsStopped }
    ));
    assert!(findings[0].fix.as_ref().unwrap().sql.is_none());
    findings[0].fix.as_mut().unwrap().sql =
        Some(culprit_model::SuggestedSql::user_statement("SET lock_timeout = '2s'"));
    assert!(decide(Policy::Creation, &s, &findings).is_empty());
    refine(Rule(Policy::Creation), &s, &mut findings);
    assert!(findings[0].fix.as_ref().unwrap().sql.is_some());
}

#[test]
fn oversized_statements_and_fixes_fail_cautiously_without_downgrading_or_clearing() {
    let (mut s, mut f) = scenario();
    let pad = " ".repeat(MAX_REFINE_SQL_BYTES + 16);
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    q.text = format!("UPDATE shop.gone_table SET x = 1;{pad}");
    q.plan = None;
    q.executions = 1.0;

    let mut gone_findings = vec![f.clone()];
    let trace = refine(Rule(Policy::Gone), &s, &mut gone_findings);
    assert!(trace.is_empty(), "oversized statement must not mark finding gone");
    assert_eq!(gone_findings[0].severity, Severity::High);
    assert!(gone_findings[0].fix.as_ref().unwrap().sql.is_some());

    f.inactive = true;
    f.fix.as_mut().unwrap().sql = Some(culprit_model::SuggestedSql::user_statement(format!(
        "CREATE INDEX ix_items_state ON shop.items (state);{pad}"
    )));
    let mut creation_findings = vec![f.clone()];
    let trace = refine(Rule(Policy::Creation), &s, &mut creation_findings);
    assert!(trace.is_empty(), "oversized fix SQL must not be cleared blindly");
    assert!(creation_findings[0].fix.as_ref().unwrap().sql.is_some());

    f.inactive = false;
    let mut work_findings = vec![f];
    let trace = refine(Rule(Policy::IndexWork), &s, &mut work_findings);
    assert!(trace.is_empty(), "oversized fix SQL must not downgrade index work");
    assert_eq!(work_findings[0].severity, Severity::High);
    assert!(work_findings[0].fix.as_ref().unwrap().sql.is_some());
}

#[test]
fn lifecycle_refine_keeps_recorded_fix_summary_and_verify_aligned_r44b_m4() {
    let (mut s, mut f) = scenario();
    let stale_fix = culprit_model::message!("check.deadlocks.counter.fix");
    let stale_verify = culprit_model::message!("check.deadlocks.counter.verify");
    f.fix.as_mut().unwrap().summary = stale_fix.render();
    f.verify = vec![stale_verify.render()];
    f.facts.messages.fix_summary = Some(stale_fix.clone());
    f.facts.messages.verify = vec![stale_verify.clone()];

    // 1. Policy::Once prepends a verify step: recorded verify must shift in sync (index 0 = new, index 1 = old).
    s.workload.as_mut().unwrap().queries[0].executions = 1.0;
    let mut once_findings = vec![f.clone()];
    refine(Rule(Policy::Once), &s, &mut once_findings);
    assert_eq!(once_findings[0].verify.len(), 2);
    if !once_findings[0].facts.messages.verify.is_empty() {
        assert_eq!(once_findings[0].facts.messages.verify.len(), 2);
        assert_eq!(once_findings[0].facts.messages.verify[0].render(), once_findings[0].verify[0]);
        assert_eq!(once_findings[0].facts.messages.verify[1].render(), once_findings[0].verify[1]);
    }

    // 2. Policy::Creation overwrites fix.summary: stale recorded fix_summary must not survive.
    let mut creation_f = f.clone();
    creation_f.inactive = true;
    let mut creation_findings = vec![creation_f];
    refine(Rule(Policy::Creation), &s, &mut creation_findings);
    if let Some(recorded) = &creation_findings[0].facts.messages.fix_summary {
        assert_eq!(recorded.render(), creation_findings[0].fix.as_ref().unwrap().summary);
    }

    // 3. Policy::Verification replaces verify wholesale: stale recorded verify must not survive.
    let mut verify_f = f.clone();
    verify_f.inactive = true;
    let mut verify_findings = vec![verify_f];
    refine(Rule(Policy::Verification), &s, &mut verify_findings);
    if let Some(recorded) = verify_findings[0].facts.messages.verify.first() {
        assert_eq!(recorded.render(), verify_findings[0].verify[0]);
    }

    // 4. Policy::IndexWork wraps fix.summary and replaces verify: recorded messages must stay aligned or clear.
    let mut work_findings = vec![f.clone()];
    refine(Rule(Policy::IndexWork), &s, &mut work_findings);
    if let Some(recorded) = &work_findings[0].facts.messages.fix_summary {
        assert_eq!(recorded.render(), work_findings[0].fix.as_ref().unwrap().summary);
    }
    if let Some(recorded) = work_findings[0].facts.messages.verify.first() {
        assert_eq!(recorded.render(), work_findings[0].verify[0]);
    }

    // 5. Policy::Gone replaces fix.summary and verify wholesale.
    s.workload.as_mut().unwrap().queries[0].text = "UPDATE shop.gone_table SET x = 1".into();
    s.workload.as_mut().unwrap().queries[0].plan = None;
    let mut gone_findings = vec![f];
    refine(Rule(Policy::Gone), &s, &mut gone_findings);
    if let Some(recorded) = &gone_findings[0].facts.messages.fix_summary {
        assert_eq!(recorded.render(), gone_findings[0].fix.as_ref().unwrap().summary);
    }
    if let Some(recorded) = gone_findings[0].facts.messages.verify.first() {
        assert_eq!(recorded.render(), gone_findings[0].verify[0]);
    }
}

fn query(s: &mut Snapshot, at: usize) -> &mut culprit_model::workload::QueryStat {
    &mut s.workload.as_mut().unwrap().queries[at]
}

fn heavy() -> Finding {
    let id = "orders-by-state";
    let mut f = finding("heavy-query", id, Category::Queries, subject(SubjectKind::Query, id));
    f.impact.db_time_share = Some(0.2);
    f.queries = vec![QueryRef { id: id.into(), plan_node: None, note: None }];
    f
}

// The aptabase-us reading: an insert stopped and another took its place, named only in one finding's fix.
#[test]
fn a_stopped_statement_names_what_may_have_replaced_it() {
    let mut s = snapshot();
    let w = s.workload.as_mut().unwrap();
    w.window_hours = Some(72.0);
    w.window_end = Some("2026-10-11T12:00:00Z".into());
    let mut events = s.tables[0].clone();
    events.name = "events".into();
    s.tables.push(events);
    let gone = query(&mut s, 0);
    gone.text = "INSERT INTO events (customer_id, kind) VALUES ($1, $2) ON CONFLICT DO NOTHING".into();
    gone.plan = None;
    gone.executions = 10_000.0;
    // Quiet for the last four hours of the window: too soon to say it stopped. It stays active and says so.
    gone.last_seen = Some("2026-10-11T08:00:00Z".into());
    let next = query(&mut s, 1);
    next.text =
        "INSERT INTO events (customer_id, kind) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET kind = $2".into();
    next.plan = None;
    let mut findings = vec![heavy()];
    refine(Rule(Policy::Stopped), &s, &mut findings);
    assert!(!findings[0].inactive);
    assert!(
        findings[0].caveats[0].starts_with("This query hasn't run in the last ")
            && findings[0].caveats[0].ends_with("too short a time to say it stopped."),
        "{:?}",
        findings[0].caveats
    );
    // Quiet since the morning before: a day of silence, so it stopped.
    query(&mut s, 0).last_seen = Some("2026-10-10T08:00:00Z".into());
    let mut findings = vec![heavy()];
    refine(Rule(Policy::Stopped), &s, &mut findings);
    assert!(findings[0].inactive);
    assert!(
        findings[0].caveats[0].ends_with(
            "Query orders-by-day, an insert into events too, still runs and may be what replaced it: check that one."
        ),
        "{:?}",
        findings[0].caveats
    );
    // A read of the same table took no write's place.
    query(&mut s, 1).text = "SELECT kind FROM events WHERE customer_id = $1".into();
    let mut findings = vec![heavy()];
    refine(Rule(Policy::Stopped), &s, &mut findings);
    assert!(!findings[0].caveats[0].contains("replaced"), "{:?}", findings[0].caveats);
}

#[test]
fn a_finding_is_history_when_every_statement_it_names_ran_once() {
    let once = |runs: [f64; 2], change: fn(&mut Finding)| {
        let mut s = snapshot();
        for (at, runs) in runs.into_iter().enumerate() {
            query(&mut s, at).executions = runs;
        }
        let mut f = heavy();
        f.queries.push(QueryRef { id: "orders-by-day".into(), plan_node: None, note: None });
        change(&mut f);
        let decisions = decide(Policy::Once, &s, &[f]);
        decisions.first().map(|decision| match decision.change {
            Change::Once { one, slow_log } => (one, slow_log),
            _ => panic!("another change"),
        })
    };
    assert_eq!(once([1.0, 1.0], |_| ()), Some((false, false)));
    assert_eq!(once([1.0, 2.0], |_| ()), None);
    assert_eq!(once([1.0, 2.0], |f| f.queries.truncate(1)), Some((true, false)));
    assert_eq!(once([1.0, 1.0], |f| f.inactive = true), None);
    assert_eq!(once([1.0, 1.0], |f| f.subject.kind = SubjectKind::Table), None, "it isn't about statements");
    assert_eq!(once([1.0, 1.0], |f| f.queries.clear()), None);
}

#[test]
fn nothing_is_created_for_statements_that_stopped() {
    let withheld = |change: fn(&mut Snapshot, &mut Finding)| {
        let (mut s, mut f) = scenario();
        f.inactive = true;
        change(&mut s, &mut f);
        let decisions = decide(Policy::Creation, &s, &[f]);
        decisions.first().map(|decision| match decision.change {
            Change::Creation { one, .. } => one,
            _ => panic!("another change"),
        })
    };
    assert_eq!(withheld(|_, _| ()), Some(true));
    assert_eq!(withheld(|_, f| f.queries.push(f.queries[0].clone())), Some(false));
    assert_eq!(withheld(|_, f| f.queries.clear()), Some(true));
    assert_eq!(withheld(|_, f| f.inactive = false), None);
    assert_eq!(withheld(|s, _| s.workload = None), None);
}

#[test]
fn a_stopped_finding_says_what_would_make_it_current() {
    let verified = |queries: usize, role: Option<FindingRole>| {
        let (s, mut f) = scenario();
        f.inactive = true;
        f.queries = vec![f.queries[0].clone(); queries];
        f.facts.refine_role = role;
        let mut findings = vec![f];
        refine(Rule(Policy::Verification), &s, &mut findings);
        findings.remove(0).verify.remove(0)
    };
    assert!(verified(0, Some(FindingRole::MissingIndex)).contains("asks for this index again"));
    assert!(verified(0, None).contains("unless it runs again"));
    assert!(verified(1, Some(FindingRole::MissingIndex)).contains("unless it runs again"));
    assert!(verified(2, None).contains("unless they run again"));
}

#[test]
fn a_candidate_without_measured_work_keeps_its_place_in_history() {
    let (mut s, mut f) = scenario();
    query(&mut s, 0).last_seen = Some("2026-10-20T00:00:00Z".into());
    query(&mut s, 0).total_time_ms = 1.0;
    query(&mut s, 0).mean_time_ms = 0.01;
    f.facts.fix_kind = Some(FixActionKind::CreateIndex);
    for (before, after) in
        [(Actionability::NeedsAttention, Actionability::Information), (Actionability::History, Actionability::History)]
    {
        f.actionability = before;
        let mut findings = vec![f.clone()];
        refine(Rule(Policy::IndexWork), &s, &mut findings);
        assert_eq!((findings[0].actionability, findings[0].facts.fix_kind), (after, None));
    }
    // Work that was measured keeps the fix and what kind it is.
    let mut findings = vec![f];
    query(&mut s, 0).total_time_ms = 1_000_000.0;
    query(&mut s, 0).mean_time_ms = 10_000.0;
    refine(Rule(Policy::IndexWork), &s, &mut findings);
    assert_eq!(findings[0].facts.fix_kind, Some(FixActionKind::CreateIndex));
}

/// Advice in parts says whether it adds an index. An expression of the reader's own filters it.
#[test]
fn an_index_in_advice_counts_by_what_the_advice_does() {
    let recommends = |role: Option<IndexAdviceRole>, change: fn(&mut Finding)| {
        let (mut s, mut f) = scenario();
        query(&mut s, 0).last_seen = Some("2026-10-20T00:00:00Z".into());
        let mut statement = culprit_model::AdviceSql::builder();
        statement.number(7);
        f.fix.as_mut().unwrap().sql = Some(culprit_model::SuggestedSql::advice(statement.build()));
        f.facts.index_advice = role;
        change(&mut f);
        with_context(&s, |cx| recommends_unfiltered_index_in(&cx.snapshot, &f, cx.profile.grammar()))
    };
    assert!(recommends(Some(IndexAdviceRole::Add), |_| ()));
    assert!(!recommends(None, |_| ()));
    assert!(!recommends(Some(IndexAdviceRole::Add), |f| f.inactive = true));
    assert!(!recommends(Some(IndexAdviceRole::Add), |f| f.fix = None));
}
