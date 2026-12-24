//! Wording can be cleaned up without touching what a finding says was measured.
use super::{super::test_support::*, Policy};
use crate::refine::RefinePolicy::Presentation as Rule;
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    Fix, Metric, Unit,
    finding::{Category, Finding, QueryRef, SubjectKind},
};

fn measured() -> Finding {
    let id = "orders-by-state";
    let mut f = finding("heavy-query", id, Category::Queries, subject(SubjectKind::Query, id));
    f.queries = vec![QueryRef { id: id.into(), plan_node: None, note: None }];
    f.impact.db_time_share = Some(0.5);
    f.metrics = vec![Metric::new("Average duration", 10_000.0, Unit::Ms)];
    f.fix = Some(Fix { summary: String::new(), sql: None, cost: Some("Writes".into()) });
    f
}

/// Everything about a finding except its words.
fn measured_part(f: &Finding) -> Finding {
    let mut f = f.clone();
    f.title.clear();
    f.summary.clear();
    f.caveats.clear();
    f.verify.clear();
    f.facts.messages = Default::default();
    f.impact.label.clear();
    if let Some(fix) = &mut f.fix {
        fix.summary.clear();
    }
    f
}

#[test]
fn presentation_changes_neither_analysis_state_nor_fix_sql() {
    let s = snapshot();
    let mut f = measured();
    let prefix = format!("\"{}\".\"shop\".\"orders\"", s.server.database);
    f.summary = format!("{prefix} is measured.");
    f.caveats = vec!["A repeated complete message.".into(), "Another caveat.".into()];
    if let Some(fix) = &mut f.fix {
        fix.summary = "A repeated complete message.".into();
        fix.sql = Some(culprit_model::SuggestedSql::user_statement(format!("SELECT * FROM {prefix}")));
    }
    let before = measured_part(&f);
    let mut findings = vec![f];
    for policy in [Policy::AbsoluteCost, Policy::Names, Policy::Caveats] {
        refine(Rule(policy), &s, &mut findings);
        assert_eq!(before, measured_part(&findings[0]));
    }
    assert!(!findings[0].summary.contains(&format!("\"{}\".", s.server.database)));
    assert_eq!(findings[0].caveats, ["Another caveat."]);
}

#[test]
fn presentation_refine_syncs_recorded_fix_summary_and_verify_r44b_m4() {
    let s = snapshot();
    let mut f = measured();

    let db_prefix = format!("\"{}\".", s.server.database);
    let qualified = format!("{db_prefix}\"shop\".\"orders\"");
    let fix_msg = culprit_model::i18n::Message::from(format!("Inspect {qualified} before deploying."));
    let verify_msg = culprit_model::i18n::Message::from(format!("Re-check {qualified} after deploying."));
    f.fix = Some(culprit_model::Fix { summary: fix_msg.render(), sql: None, cost: None });
    f.verify = vec![verify_msg.render()];
    f.facts.messages.fix_summary = Some(fix_msg);
    f.facts.messages.verify = vec![verify_msg];

    let mut findings = vec![f];
    refine(Rule(Policy::Names), &s, &mut findings);
    let refined = &findings[0];

    assert!(!refined.fix.as_ref().unwrap().summary.contains(&db_prefix));
    assert!(!refined.verify[0].contains(&db_prefix));
    assert_eq!(
        refined.facts.messages.fix_summary.as_ref().expect("fix_summary").render(),
        refined.fix.as_ref().unwrap().summary,
        "recorded fix_summary must match prefix-stripped fix.summary"
    );
    assert_eq!(
        refined.facts.messages.verify[0].render(),
        refined.verify[0],
        "recorded verify[0] must match prefix-stripped verify[0]"
    );
}

#[test]
fn repeated_caveats_preserve_complete_messages_in_every_script() {
    let s = snapshot();
    let mut f = finding("tuning-advice", "x", Category::Indexes, subject(SubjectKind::Table, "app.job_runs"));
    f.summary = "索引有帮助。每次写入都有代价。".into();
    f.fix = Some(Fix { summary: "Rien à créer : ix_a existe déjà.".into(), sql: None, cost: None });
    f.caveats = vec![
        f.summary.clone(),
        f.fix.as_ref().unwrap().summary.clone(),
        "It costs every write. Measure it first.".into(),
        "Quoted, as recorded:\nIt costs every write.".into(),
        "It costs every write. Measure it first.".into(),
    ];
    let mut findings = vec![f];
    refine(Rule(Policy::Caveats), &s, &mut findings);
    assert_eq!(
        findings[0].caveats,
        ["It costs every write. Measure it first.", "Quoted, as recorded:\nIt costs every write.",]
    );
}

/// A finding about two statements costs more than the one its title names, until the other's share is no more than
/// rounding.
#[test]
fn a_title_says_the_cost_only_of_the_statement_it_names() {
    let titled = |other_ms: f64| {
        let mut s = snapshot();
        let workload = s.workload.as_mut().unwrap();
        workload.total_time_ms = 1e9;
        workload.queries[0].total_time_ms = 1.0;
        workload.queries[1].total_time_ms = other_ms;
        let mut f = measured();
        f.queries.push(QueryRef { id: "orders-by-day".into(), plan_node: None, note: None });
        f.impact.db_time_share = Some((1.0 + other_ms) / 1e9);
        let mut findings = vec![f];
        assert_eq!(refine(Rule(Policy::AbsoluteCost), &s, &mut findings).len(), 1);
        !findings[0].title.is_empty()
    };
    assert!(titled(0.9));
    assert!(!titled(1.0));
}

/// What a finding cost and how often its statement ran are added only while it is current.
#[test]
fn a_cost_is_said_for_a_current_finding_about_its_statements() {
    let changed = |change: fn(&mut Finding)| {
        let mut f = measured();
        change(&mut f);
        let mut findings = vec![f];
        refine(Rule(Policy::AbsoluteCost), &snapshot(), &mut findings).len()
    };
    assert_eq!(changed(|_| {}), 1);
    assert_eq!(changed(|f| f.inactive = true), 0);
    assert_eq!(changed(|f| f.impact.db_time_share = None), 0);
}

#[test]
fn the_title_of_a_statement_that_stopped_is_in_the_past() {
    let titled = |last_seen: &str| {
        let mut s = snapshot();
        let workload = s.workload.as_mut().unwrap();
        workload.window_hours = Some(240.0);
        workload.queries[0].first_seen = Some(ScanFixture::WINDOW_START.into());
        workload.queries[0].last_seen = Some(last_seen.into());
        let mut findings = vec![measured()];
        refine(Rule(Policy::AbsoluteCost), &s, &mut findings);
        findings.remove(0).title
    };
    let (running, stopped) = (titled(ScanFixture::TAKEN_AT), titled("2026-10-08T12:00:00Z"));
    assert!(running.contains(" takes ") && stopped.contains(" took "), "{running} | {stopped}");
}

/// A name loses its database only where the engine writes one, and only when the scan knows which it was.
#[test]
fn a_name_keeps_a_prefix_that_isnt_the_scans_database() {
    let shortened = |change: fn(&mut Snapshot)| {
        let mut s = snapshot();
        let mut f = measured();
        f.summary = format!("\"{}\".\"shop\".\"orders\" is measured.", s.server.database);
        change(&mut s);
        let mut findings = vec![f];
        refine(Rule(Policy::Names), &s, &mut findings).len()
    };
    assert_eq!(shortened(|_| {}), 1);
    assert_eq!(shortened(|s| s.server.database = "archive".into()), 0);
}
