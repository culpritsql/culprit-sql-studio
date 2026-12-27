use super::*;
use culprit_model::finding::SubjectKind;

#[test]
fn tampered_orphaned_recorded_messages_are_cleared_on_redaction_r44b_h9() {
    use culprit_check_kit::test_support::{profile::engine, unworded_finding};
    use culprit_model::i18n::{Message, MessageValue};
    use culprit_model::{Fix, Metric, Unit};

    let mut tampered = unworded_finding();
    tampered.metrics = vec![Metric::new("Count", 3.0, Unit::Count)];
    tampered.facts.messages.fix_summary = Some(Message::from("CANARY_FIX_999"));
    tampered.facts.messages.verify = vec![Message::from("CANARY_VERIFY_999")];
    tampered.facts.messages.metric_texts.insert(0, MessageValue::Text("CANARY_TEXTLESS_METRIC_999".into()));
    tampered.facts.messages.metric_texts.insert(5, MessageValue::Text("CANARY_OOB_METRIC_999".into()));

    redact_finding_text(&mut tampered, |f| f, engine().spec(), &|_| None);
    let debug = format!("{tampered:?}");
    assert!(!debug.contains("CANARY_FIX_999"), "orphaned fix_summary leaked: {debug}");
    assert!(!debug.contains("CANARY_VERIFY_999"), "out-of-bounds verify message leaked: {debug}");
    assert!(!debug.contains("CANARY_TEXTLESS_METRIC_999"), "orphaned metric_text leaked: {debug}");
    assert!(!debug.contains("CANARY_OOB_METRIC_999"), "out-of-bounds metric_text leaked: {debug}");
    assert!(tampered.facts.messages.fix_summary.is_none());
    assert!(tampered.facts.messages.verify.is_empty());
    assert!(tampered.facts.messages.metric_texts.is_empty());

    // Partial out-of-bounds verify alongside real A2 catalog messages: real step survives, extra entry truncated.
    let last_run_verify = culprit_model::message!(
        "check.last_actual_plans.last_query_plan_stats.verify",
        queries = culprit_model::message!("ui.common.view.queries"),
        last_run = culprit_model::message!("ui.common.last_run")
    );
    let deadlock_verify = culprit_model::message!("check.deadlocks.counter.verify");
    let deadlock_fix = culprit_model::message!("check.deadlocks.counter.fix");
    let mut a2 = unworded_finding();
    a2.fix = Some(Fix { summary: deadlock_fix.render(), sql: None, cost: None });
    a2.verify = vec![last_run_verify.render(), deadlock_verify.render()];
    a2.facts.messages.fix_summary = Some(deadlock_fix);
    a2.facts.messages.verify = vec![last_run_verify, deadlock_verify, Message::from("CANARY_TRAILING_VERIFY_999")];

    redact_finding_text(&mut a2, |f| f, engine().spec(), &|_| None);
    let debug_a2 = format!("{a2:?}");
    assert!(!debug_a2.contains("CANARY_TRAILING_VERIFY_999"), "trailing verify leaked: {debug_a2}");
    assert_eq!(a2.facts.messages.verify.len(), 2);
    assert!(a2.verify[0].contains("pick \"Last run\""), "A2 Last run lost: {}", a2.verify[0]);
    assert!(
        a2.fix.as_ref().unwrap().summary.contains("Find \"deadlock detected\""),
        "A2 deadlock detected lost: {}",
        a2.fix.as_ref().unwrap().summary
    );
    assert_eq!(a2.verify[1], "Re-scan later: the counter stops growing.");
}

/// A finding about this subject, from the check that names the whole table.
fn about(kind: SubjectKind, name: &str) -> Finding<FindingFacts> {
    use crate::refine::test_support::{finding, subject};
    let mut finding = finding("heavy-query", "q1", culprit_model::finding::Category::Queries, subject(kind, name));
    finding.facts.refine_role = None;
    finding
}

/// Two readers of the same text must agree on what to hide.
#[test]
fn text_is_withheld_when_two_grammars_disagree() {
    use crate::test_grammar::{BRACKET_GRAMMAR as TEST_GRAMMAR, DOUBLE_GRAMMAR};
    let masked = |first: &'static str, second: &'static str| {
        mask_finding_text("a b", &[&TEST_GRAMMAR, &DOUBLE_GRAMMAR], |_, grammar| {
            if std::ptr::eq(grammar, &TEST_GRAMMAR) { first.into() } else { second.into() }
        })
    };
    assert_eq!(masked("a b", "a b").as_deref(), Some("a b"));
    assert_eq!(masked("a …", "a …").as_deref(), Some("a …"));
    assert_eq!(masked("a …", "a b").as_deref(), Some("a …"));
    assert_eq!(masked("a b", "… b").as_deref(), Some("… b"));
    assert_eq!(masked("a …", "… b"), None);
}

/// Every reader that could have written a part of the finding must check it.
#[test]
fn a_finding_is_read_with_the_grammars_its_evidence_came_from() {
    use culprit_check_kit::test_support::profile::{ID, PROFILE, QUALIFIED_PROFILE};
    use culprit_model::finding::{FindingPlanChange, FindingPlanRecommendation, FindingRuntimeVariation, QueryRef};
    let roster = culprit_model::Roster::new([&PROFILE, &QUALIFIED_PROFILE], &[]).unwrap();
    type Plan = Option<(&'static culprit_model::EngineId, Option<&'static str>)>;
    static OWNER: culprit_model::EngineId = ID;
    const FROM: Plan = Some((&OWNER, Some("from")));
    const TO: Plan = Some((&OWNER, Some("to")));
    let count = |change: &dyn Fn(&mut Finding<FindingFacts>), rows: &[(&'static str, Plan, Plan)]| {
        let mut finding = about(SubjectKind::Query, "q1");
        finding.queries = vec![QueryRef { id: "q1".into(), plan_node: None, note: None }];
        finding.facts.plan_change = Some(FindingPlanChange { from: "from".into(), to: "to".into() });
        change(&mut finding);
        let queries = rows.iter().map(|&(id, current_plan, retained_plan)| FindingQueryEvidence {
            id,
            current_plan,
            retained_plan,
        });
        let mut grammars = Vec::new();
        collect_finding_evidence_grammars(&finding, &finding.facts, queries, &roster, &mut grammars).unwrap();
        grammars.len()
    };
    let both = [("q1", FROM, TO)];
    assert_eq!(count(&|_| {}, &both), 1, "its own two plans explain everything it says");
    assert_eq!(count(&|_| {}, &[("q1", FROM, TO), ("q2", None, None)]), 1, "another statement isn't part of it");
    assert_eq!(count(&|_| {}, &[("q1", FROM, None)]), 2);
    assert_eq!(count(&|_| {}, &[("q1", None, TO)]), 2);
    assert_eq!(count(&|_| {}, &[]), 2);
    assert_eq!(count(&|_| {}, &[both[0], both[0]]), 2, "two statements with one ID");
    assert_eq!(count(&|finding| finding.facts.plan_change = None, &both), 2);
    assert_eq!(count(&|finding| finding.queries[0].plan_node = Some(1), &both), 2);
    let recommended = |plan: &'static str| {
        move |finding: &mut Finding<FindingFacts>| {
            finding.facts.recommended_plan =
                Some(FindingPlanRecommendation { plan: plan.into(), cpu_saved_share: None });
        }
    };
    assert_eq!(count(&recommended("to"), &both), 1);
    assert_eq!(count(&recommended("third"), &both), 2);
    let averages = FindingRuntimeVariation::PlanAverages { faster_plan: "from".into(), slower_plan: "to".into() };
    assert_eq!(count(&|finding| finding.facts.runtime_variation = Some(averages.clone()), &both), 2);
    assert_eq!(
        count(&|finding| finding.facts.runtime_variation = Some(FindingRuntimeVariation::RuntimeTail), &both),
        1
    );
    let baseline = |query: &'static str| {
        move |finding: &mut Finding<FindingFacts>| {
            finding.facts.plan_baseline = Some(culprit_model::reports::digest::PlanBaseline {
                query: query.into(),
                mean_ms: 1.0,
                observed_until: "2026-10-11T12:00:00Z".into(),
            });
        }
    };
    let rows = [("q1", FROM, TO), ("q2", FROM, TO)];
    assert_eq!(count(&baseline("q1"), &rows), 1);
    assert_eq!(count(&baseline("q2"), &rows), 2);
    let second = |finding: &mut Finding<FindingFacts>| {
        finding.queries.push(QueryRef { id: "q2".into(), plan_node: None, note: None });
    };
    assert_eq!(count(&second, &rows), 2, "no one statement owns the plans");
}

#[test]
fn a_shared_fact_loses_only_the_part_that_is_no_name() {
    use culprit_model::plan::deadlock::{DeadlockGroup, DeadlockPattern};
    let group = |objects: &[&str]| {
        let objects = objects.iter().map(|&object| object.into()).collect();
        Some(DeadlockGroup { pattern: DeadlockPattern::KeyLookup, objects })
    };
    let shared = |rule: &str| {
        let mut finding = about(SubjectKind::Table, "orders");
        finding.facts.deadlock_group = group(&["app.items", "app.orders WHERE id = 7"]);
        finding.facts.cleanup_holder = Some("worker password=hunter2".into());
        finding.facts.cleanup_retention_key = Some("slot-7".into());
        finding.facts.rule_id = Some(rule.into());
        redact_finding_text(
            &mut finding,
            |facts| facts,
            culprit_check_kit::test_support::profile::engine().spec(),
            &|_| None,
        );
        finding.facts
    };
    let facts = shared("sql-lint:select-star");
    assert_eq!(facts.deadlock_group, group(&["app.items"]));
    let holder = facts.cleanup_holder.unwrap();
    assert!(holder.starts_with("worker") && !holder.contains("hunter2"), "{holder}");
    assert_eq!(facts.cleanup_retention_key.as_deref(), Some("slot-7"));
    assert_eq!(facts.rule_id.as_deref(), Some("sql-lint:select-star"));
    for text in ["", "id = 7"] {
        assert_eq!(shared(text).rule_id, None);
    }
}
