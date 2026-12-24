//! What one finding keeps of another that it takes in.
use super::{super::test_support::*, Absorption, trace};
use culprit_check_kit::workload_finding::{QueryImpact, query_impact};
use culprit_model::{
    Severity,
    finding::{Actionability, Category, Finding, QueryRef, SubjectKind},
    key,
    workload::QueryStat,
};

fn apply_query_impact(f: &mut Finding, impact: &QueryImpact) {
    f.impact.db_time_share = Some(impact.share);
    f.impact.time_ms_per_day = impact.per_day_ms;
    f.impact.set_keyed_label(key!("support.impact.share"), culprit_model::format::database_time_share(impact.share));
}

fn absorb(s: &Snapshot, findings: &mut Vec<Finding>) {
    let decision = with_context(s, |cx| Absorption::decide(&cx.snapshot, findings, 0, 1));
    decision.apply_state(findings);
    decision.render(findings, None);
    decision.finish(findings);
}

/// A finding of `check` about the statements `ids`.
fn about(check: &str, key: &str, ids: &[&str]) -> Finding {
    let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Table, "shop.orders"));
    f.queries = ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    f
}

#[test]
fn absorption_keeps_each_querys_recorded_note() {
    let s = snapshot();
    let (id, other) = (&queries(&s)[0].id, &queries(&s)[1].id);
    let mut target = about("lock-time", id, &[id]);
    target.facts.refine_role = Some(culprit_model::finding::FindingRole::LockTime);
    let mut source = about("lock-time", other, &[other]);
    source.facts.refine_role = Some(culprit_model::finding::FindingRole::LockTime);
    source.queries[0].note = Some("Its own measured wait and period.".into());
    let mut findings = vec![target, source];
    let decision = with_context(&s, |cx| Absorption::decide(&cx.snapshot, &findings, 0, 1));
    decision.apply_state(&mut findings);
    decision.render(&mut findings, Some("Another statement's wait.".into()));
    decision.finish(&mut findings);
    assert_eq!(findings[0].queries[1].note.as_deref(), Some("Its own measured wait and period."));
}

#[test]
fn absorption_updates_share_labels_by_identity_and_preserves_custom_labels() {
    let s = snapshot();
    let (first, second) = (&queries(&s)[0], &queries(&s)[1]);
    let mut target = about("heavy-query", &first.id, &[&first.id]);
    let source = about("heavy-query", &second.id, &[&second.id]);
    apply_query_impact(&mut target, &query_impact(s.workload.as_ref().unwrap(), &[first]).unwrap());
    // Display words can change independently of the numeric state and label identity.
    target.impact.label = "A translated share label".into();
    let mut findings = vec![target.clone(), source.clone()];
    let decision = with_context(&s, |cx| Absorption::decide(&cx.snapshot, &findings, 0, 1));
    decision.apply_state(&mut findings);
    decision.render(&mut findings, None);
    assert_eq!(findings[0].impact.db_time_share, Some(1.0));
    assert_eq!(findings[0].impact.label, culprit_model::format::database_time_share(1.0));

    // A custom label can have exactly the same words as a share label without becoming one.
    let custom = culprit_model::format::database_time_share(0.5);
    target.impact.set_label(&custom);
    let mut findings = vec![target, source];
    let decision = with_context(&s, |cx| Absorption::decide(&cx.snapshot, &findings, 0, 1));
    decision.apply_state(&mut findings);
    decision.render(&mut findings, None);
    assert_eq!(findings[0].impact.db_time_share, Some(1.0));
    assert_eq!(findings[0].impact.label, custom);
}

// CX-11: large-rows listed four statements and claimed the share of three: folding log-volume's statement in kept
// the larger of the two shares. A finding's share counts every statement it lists.
#[test]
fn a_finding_that_absorbs_another_counts_every_statement_it_lists() {
    let mut s = snapshot();
    let workload = s.workload.as_mut().unwrap();
    let third = QueryStat { id: "third".into(), total_time_ms: 500_000.0, ..workload.queries[0].clone() };
    workload.queries.push(third);
    workload.total_time_ms = 4_000_000.0;
    let w = s.workload.as_ref().unwrap();
    let ids: Vec<String> = w.queries.iter().take(3).map(|q| q.id.clone()).collect();
    let share = |of: &[String]| {
        let qs: Vec<&QueryStat> = of.iter().filter_map(|id| w.query(id)).collect();
        query_impact(s.workload.as_ref().unwrap(), &qs).unwrap().share
    };
    let sharing = |check: &str, of: &[String], share: Option<f64>| {
        let mut f = finding(check, &of.join("+"), Category::Queries, subject(SubjectKind::Table, "public.x"));
        f.impact.db_time_share = share;
        f.queries = of.iter().map(|id| QueryRef { id: id.clone(), plan_node: None, note: None }).collect();
        f
    };
    let (two, one) = (ids[..2].to_vec(), ids[2..].to_vec());
    let mut findings =
        vec![sharing("large-rows", &two, Some(share(&two))), sharing("log-volume", &one, Some(share(&one)))];
    absorb(&s, &mut findings);
    assert_eq!(findings.len(), 1);
    assert!((findings[0].impact.db_time_share.unwrap() - share(&ids)).abs() < 1e-9, "{:?}", findings[0].impact);
    // A finding with no share of its own counts its statements too once it takes one in.
    let mut findings = vec![sharing("hot-rows", &two, None), sharing("lock-time", &one, Some(share(&one)))];
    absorb(&s, &mut findings);
    assert!((findings[0].impact.db_time_share.unwrap() - share(&ids)).abs() < 1e-9, "{:?}", findings[0].impact);
    // A share that isn't its statements' (a scan's part of a plan) is kept as the larger of the two.
    let mut findings =
        vec![sharing("filtered-scan", &two, Some(0.001)), sharing("log-volume", &one, Some(share(&one)))];
    absorb(&s, &mut findings);
    assert_eq!(findings[0].impact.db_time_share, Some(0.001f64.max(share(&one))));
}

/// What is over can't make a current finding worse.
#[test]
fn absorption_takes_the_higher_grade_of_what_still_happens() {
    let s = snapshot();
    let (first, second) = (&queries(&s)[0].id, &queries(&s)[1].id);
    let severity = |change: fn(&mut Finding), s: &Snapshot| {
        let mut source = about("lock-time", second, &[second]);
        source.severity = Severity::High;
        change(&mut source);
        let mut findings = vec![about("heavy-query", first, &[first]), source];
        absorb(s, &mut findings);
        findings[0].severity
    };
    assert_eq!(severity(|_| (), &s), Severity::High);
    assert_eq!(severity(|source| source.inactive = true, &s), Severity::Low);
    assert_eq!(severity(|source| source.actionability = Actionability::History, &s), Severity::Low);
    let mut once = snapshot();
    once.workload.as_mut().unwrap().queries[1].executions = 1.0;
    assert_eq!(severity(|_| (), &once), Severity::Low);
}

#[test]
fn absorption_notes_only_the_statements_it_brought() {
    let s = snapshot();
    let (first, second) = (&queries(&s)[0].id, &queries(&s)[1].id);
    let noted = |target: &[&str], own: Option<&str>| {
        let mut into = about("lock-time", first, target);
        into.queries[0].note = own.map(Into::into);
        let mut findings = vec![into, about("lock-time", second, &[second])];
        let decision = with_context(&s, |cx| Absorption::decide(&cx.snapshot, &findings, 0, 1));
        decision.apply_state(&mut findings);
        decision.render(&mut findings, Some("Waited.".into()));
        findings[0].queries.iter().map(|query| query.note.clone()).collect::<Vec<_>>()
    };
    assert_eq!(noted(&[first], None), [None, Some("Waited.".to_owned())]);
    assert_eq!(noted(&[second], None), [Some("Waited.".to_owned())]);
    assert_eq!(noted(&[second], Some("Its own.")), [Some("Its own.".to_owned())]);
}

#[test]
fn a_trace_names_the_table_it_was_about() {
    let traced = |kind| {
        let mut source = about("lock-time", "one", &[]);
        source.subject.kind = kind;
        trace("a-rule", &[about("lock-time", "two", &[]), source], 1, 0).tables
    };
    assert_eq!(traced(SubjectKind::Table), ["shop.orders"]);
    assert_eq!(traced(SubjectKind::Index), [""; 0]);
}
