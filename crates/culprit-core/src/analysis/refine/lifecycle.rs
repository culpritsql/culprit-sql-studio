//! Core fixture tests for portable lifecycle refinement rules in `culprit_checks::refine::lifecycle`.

use super::{Finding, RefineFixture, Severity, SubjectKind, core_snapshot, support, with_profile};
use crate::SnapshotDraft as Snapshot;
pub(super) use culprit_checks::refine::RefinePolicy::Lifecycle as Rule;
pub(super) use culprit_checks::refine::lifecycle::Policy;
use culprit_checks::refine::lifecycle::{Change, Decision as PortableDecision};
use culprit_model::finding::{Actionability, NothingToCheck};
use culprit_model::refinement::{FixWithholdingBasis, HistoryBasis, RefinementOutcome};
use culprit_model::t;

#[derive(Clone, Debug, PartialEq)]
struct Decision {
    at: usize,
    queries: Vec<String>,
    tables: Vec<String>,
    change: Change,
}

impl Decision {
    fn from_portable(d: PortableDecision) -> Self {
        Self { at: d.at, queries: d.queries, tables: d.tables, change: d.change }
    }

    fn to_portable(&self) -> PortableDecision {
        PortableDecision {
            at: self.at,
            queries: self.queries.clone(),
            tables: self.tables.clone(),
            change: self.change.clone(),
        }
    }

    fn apply_state(&self, f: &mut Finding) {
        self.to_portable().apply_state(f);
    }

    fn render(&self, s: &Snapshot, f: &mut Finding) {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&s.server.engine)).unwrap();
        let owner = roster.require(&s.server.engine).unwrap();
        let access = culprit_model::engine_access::EngineAccess::admitted(owner);
        let portable = self.to_portable();
        with_profile(
            s,
            access.profile(),
            Some(access),
            None,
            crate::engines::builtin_analysis_policies(),
            None,
            |cx| portable.render(cx, f),
        );
    }
}

pub(super) fn has_measured_index_work(s: &Snapshot, f: &Finding) -> bool {
    culprit_checks::refine::lifecycle::has_measured_index_work(&core_snapshot(s, None), f)
}

fn decide(
    policy: Policy,
    s: &Snapshot,
    findings: &[Finding],
    profile: impl Fn() -> &'static culprit_model::Profile,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<Decision> {
    with_profile(s, profile(), None, plans, crate::engines::builtin_analysis_policies(), None, |cx| {
        culprit_checks::refine::lifecycle::decide(policy, cx, findings)
            .into_iter()
            .map(Decision::from_portable)
            .collect()
    })
}

pub(super) fn stopped_running(s: &Snapshot, findings: &mut Vec<Finding>) {
    Rule(Policy::Stopped).refine_fixture(s, findings);
}

#[cfg(test)]
mod tests {
    use super::{
        Actionability, Change, Decision, Finding, FixWithholdingBasis, HistoryBasis, NothingToCheck, Policy,
        RefineFixture, RefinementOutcome, Rule, Severity, SubjectKind, decide, support, t,
    };
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::finding::{Category, QueryRef};
    use culprit_model::{Fix, WorkloadKind};

    fn scenario() -> (Snapshot, Finding) {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let w = s.workload.as_mut().unwrap();
        w.timeline = None;
        w.window_hours = Some(96.0);
        w.window_end = Some("2026-10-20T00:00:00Z".into());
        let q = &mut w.queries[0];
        q.first_seen = Some("2026-10-16T00:00:00Z".into());
        q.last_seen = Some("2026-10-18T00:00:00Z".into());
        q.executions = 100.0;
        q.trend = None;
        let mut f = support::finding(
            "acme.observation",
            "example",
            Category::Queries,
            support::subject(SubjectKind::Query, &q.id),
        );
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
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let mut table = snapshot.tables[0].clone();
        table.schema = "shop".into();
        table.name = "orders".into();
        let mut other = table.clone();
        other.schema = "archive".into();
        snapshot.tables = vec![table, other];
        let mut first = snapshot.queries()[0].clone();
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
                let decisions =
                    decide(Policy::Stopped, &snapshot, std::slice::from_ref(&finding), || owner.spec(), None);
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
            Rule(Policy::Gone).refine_fixture(snapshot, &mut selected);
            let gone = selected[0].facts.base.nothing_to_check == Some(NothingToCheck::Gone);
            assert_eq!(selected[0].fix.as_ref().unwrap().sql.is_none(), gone);
            gone
        };
        let mut first = snapshot.queries()[0].clone();
        let plan = first.plan.take().unwrap();
        for (target, gone) in [
            ("shop.gone_table", true),
            ("[culprit_demo].[shop].[gone_table]", true),
            ("[other].[shop].[gone_table]", false),
            ("[shop].[orders]", false),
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

        let mut wire = plan.portable().clone();
        wire.root.kind = culprit_model::plan::NodeKind::Modify;
        wire.root.object = Some("shop.gone_table".into());
        wire.root.children.clear();
        for (relation, gone) in [
            (crate::analysis::plan_fixture::relation("shop.gone_table"), true),
            (crate::analysis::plan_fixture::relation("other.shop.gone_table"), false),
            (None, false),
        ] {
            wire.root.names.relation = relation.clone();
            first.plan =
                Some(culprit_portable_roster::BuiltinPlan::from_parts(wire.clone(), plan.native().cloned()).unwrap());
            snapshot.workload.as_mut().unwrap().queries = vec![first.clone(), second.clone()];
            assert_eq!(withholds_fix(&snapshot, &finding), gone, "{relation:?}");
        }
    }

    #[test]
    fn a_read_needs_the_local_identity_of_every_access_before_withholding_a_fix() {
        let (mut snapshot, finding) = scenario();
        let mut query = snapshot.queries()[0].clone();
        let plan = query.plan.take().unwrap();
        query.text = "SELECT * FROM shop.old_table JOIN shop.older ON old_table.id=older.id".into();
        let mut wire = plan.portable().clone();
        wire.root.kind = culprit_model::plan::NodeKind::Scan;
        wire.root.object = Some("shop.old_table".into());
        wire.root.names.relation = crate::analysis::plan_fixture::relation("shop.old_table");
        wire.root.children.clear();
        let mut child = wire.root.clone();
        child.id += 1;
        child.object = Some("shop.older".into());
        for (relation, gone) in [
            (crate::analysis::plan_fixture::relation("shop.older"), true),
            (crate::analysis::plan_fixture::relation("shop.orders"), false),
            (crate::analysis::plan_fixture::relation("other.shop.older"), false),
            (None, false),
        ] {
            child.names.relation = relation.clone();
            wire.root.children = vec![child.clone()];
            query.plan =
                Some(culprit_portable_roster::BuiltinPlan::from_parts(wire.clone(), plan.native().cloned()).unwrap());
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            let mut selected = vec![finding.clone()];
            Rule(Policy::Gone).refine_fixture(&snapshot, &mut selected);
            assert_eq!(selected[0].facts.base.nothing_to_check == Some(NothingToCheck::Gone), gone, "{relation:?}");
            assert_eq!(selected[0].fix.as_ref().unwrap().sql.is_none(), gone);
        }
    }

    #[test]
    fn history_is_decided_and_applied_before_any_words_change() {
        let (s, f) = scenario();
        let mut findings = vec![f.clone()];
        let decisions = decide(
            Policy::Stopped,
            &s,
            &findings,
            || {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            },
            None,
        );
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
            d.render(&s, &mut findings[d.at]);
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
            s.workload.as_mut().unwrap().queries[0].executions =
                if matches!(policy, Policy::Once) { 1.0 } else { 100.0 };
            let expected = decide(
                policy,
                &s,
                &[f.clone()],
                || {
                    let engine_id = s.server.engine.clone();
                    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                    let owner = roster.require(&engine_id).unwrap();
                    owner.spec()
                },
                None,
            );
            let mut rewritten = f.clone();
            rewritten.title = "Completely different title".into();
            rewritten.summary = "Until nobody knows. It also did something.".into();
            rewritten.caveats = vec!["A translated caveat".into()];
            rewritten.verify = vec!["Some other verification wording".into()];
            rewritten.fix.as_mut().unwrap().summary = "Another explanation of the same SQL".into();
            assert_eq!(
                expected,
                decide(
                    policy,
                    &s,
                    &[rewritten],
                    || {
                        let engine_id = s.server.engine.clone();
                        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                        let owner = roster.require(&engine_id).unwrap();
                        owner.spec()
                    },
                    None
                )
            );
        }
    }

    // A check's own "nothing to check" step is kept by what it says, whatever language it is said in.
    #[test]
    fn a_checks_nothing_to_check_step_is_kept_in_another_language() {
        let (s, mut f) = scenario();
        f.inactive = true;
        culprit_model::i18n::scope("fr", || {
            let step = t!("check.missing_index.verify.stopped");
            assert!(!step.starts_with("Nothing to check"), "{step}");
            let mut kept = f.clone();
            kept.verify = vec![step.clone()];
            kept.facts.nothing_to_check = Some(NothingToCheck::UntilItReturns);
            let mut replaced = f.clone();
            replaced.verify = vec![t!("check.missing_index.verify.too_small", table = "orders", rows = "1M")];
            replaced.facts.nothing_to_check = Some(NothingToCheck::WhileSmall);
            let mut findings = vec![kept, replaced];
            Rule(Policy::Verification).refine_fixture(&s, &mut findings);
            assert_eq!(findings[0].verify, [step]);
            assert_eq!(findings[1].verify, [t!("refine.lifecycle.verify_if_it_runs_again")]);
            assert_eq!(findings[1].facts.nothing_to_check, Some(NothingToCheck::UntilItReturns));
        });
    }

    #[test]
    fn replacing_verification_retires_its_counter_explanation() {
        let (s, original) = scenario();
        for change in [Change::Gone, Change::IndexWork, Change::Verification] {
            let mut finding = original.clone();
            finding.facts.advice.running_totals_explained = true;
            let decision = Decision { at: 0, queries: vec![], tables: vec!["shop.orders".into()], change };
            decision.apply_state(&mut finding);
            decision.render(&s, &mut finding);
            assert!(!finding.facts.advice.running_totals_explained);
        }
    }

    #[test]
    fn missing_linked_queries_cannot_establish_history_for_the_whole_finding() {
        let (mut s, mut f) = scenario();
        f.queries.push(QueryRef { id: "not-in-the-scan".into(), plan_node: None, note: None });
        let mut findings = vec![f];
        let trace = Rule(Policy::Stopped).refine_fixture_traced(&s, &mut findings);
        assert!(!findings[0].inactive);
        assert!(!trace.iter().any(|r| matches!(r.outcome, RefinementOutcome::Historical { .. })));
        assert!(trace.iter().any(|r|matches!(&r.outcome,RefinementOutcome::InsufficientEvidence {missing_queries} if missing_queries==&vec!["not-in-the-scan".to_string()])));
        s.workload.as_mut().unwrap().queries[0].executions = 1.0;
        Rule(Policy::Once).refine_fixture(&s, &mut findings);
        assert_ne!(findings[0].actionability, Actionability::History);
        assert_eq!(findings[0].impact.score, 80.0);
        s.tables.clear();
        Rule(Policy::Gone).refine_fixture(&s, &mut findings);
        assert!(findings[0].fix.as_ref().unwrap().sql.is_some());
    }

    #[test]
    fn slow_log_decisions_distinguish_one_logged_run_from_one_execution() {
        let (mut s, f) = scenario();
        let w = s.workload.as_mut().unwrap();
        w.kind = Some(WorkloadKind::SlowLog);
        w.queries[0].executions = 1.0;
        let mut findings = vec![f];
        let stopped = Rule(Policy::Stopped).refine_fixture_traced(&s, &mut findings);
        assert!(
            !stopped
                .iter()
                .any(|d| matches!(d.outcome, RefinementOutcome::Historical { basis: HistoryBasis::Stopped, .. }))
        );
        let trace = Rule(Policy::Once).refine_fixture_traced(&s, &mut findings);
        assert!(matches!(
            trace[0].outcome,
            RefinementOutcome::Historical { basis: HistoryBasis::SingleLoggedExecution, .. }
        ));
        assert!(findings[0].caveats[0].contains("Other executions may be faster, filtered out or no longer retained"));
    }

    #[test]
    fn stopped_statements_withhold_creation_but_keep_diagnostic_settings() {
        let (s, mut f) = scenario();
        f.inactive = true;
        let mut findings = vec![f];
        let trace = Rule(Policy::Creation).refine_fixture_traced(&s, &mut findings);
        assert!(matches!(
            trace[0].outcome,
            RefinementOutcome::FixWithheld { basis: FixWithholdingBasis::StatementsStopped }
        ));
        assert!(findings[0].fix.as_ref().unwrap().sql.is_none());
        findings[0].fix.as_mut().unwrap().sql =
            Some(culprit_model::SuggestedSql::user_statement("SET lock_timeout = '2s'"));
        assert!(
            decide(
                Policy::Creation,
                &s,
                &findings,
                || {
                    let engine_id = s.server.engine.clone();
                    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                    let owner = roster.require(&engine_id).unwrap();
                    owner.spec()
                },
                None
            )
            .is_empty()
        );
        Rule(Policy::Creation).refine_fixture(&s, &mut findings);
        assert!(findings[0].fix.as_ref().unwrap().sql.is_some());
    }

    #[test]
    fn oversized_statements_and_fixes_fail_cautiously_without_downgrading_or_clearing() {
        let (mut s, mut f) = scenario();
        let pad = " ".repeat(culprit_checks::refine::MAX_REFINE_SQL_BYTES + 16);
        let q = &mut s.workload.as_mut().unwrap().queries[0];
        q.text = format!("UPDATE shop.gone_table SET x = 1;{pad}");
        q.plan = None;
        q.executions = 1.0;

        let mut gone_findings = vec![f.clone()];
        let trace = Rule(Policy::Gone).refine_fixture_traced(&s, &mut gone_findings);
        assert!(trace.is_empty(), "oversized statement must not mark finding gone");
        assert_eq!(gone_findings[0].severity, Severity::High);
        assert!(gone_findings[0].fix.as_ref().unwrap().sql.is_some());

        f.inactive = true;
        f.fix.as_mut().unwrap().sql = Some(culprit_model::SuggestedSql::user_statement(format!(
            "CREATE INDEX ix_items_state ON shop.items (state);{pad}"
        )));
        let mut creation_findings = vec![f.clone()];
        let trace = Rule(Policy::Creation).refine_fixture_traced(&s, &mut creation_findings);
        assert!(trace.is_empty(), "oversized fix SQL must not be cleared blindly");
        assert!(creation_findings[0].fix.as_ref().unwrap().sql.is_some());

        f.inactive = false;
        let mut work_findings = vec![f];
        let trace = Rule(Policy::IndexWork).refine_fixture_traced(&s, &mut work_findings);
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
        f.facts.base.messages.fix_summary = Some(stale_fix.clone());
        f.facts.base.messages.verify = vec![stale_verify.clone()];

        // 1. Policy::Once prepends a verify step: recorded verify must shift in sync (index 0 = new, index 1 = old).
        s.workload.as_mut().unwrap().queries[0].executions = 1.0;
        let mut once_findings = vec![f.clone()];
        Rule(Policy::Once).refine_fixture(&s, &mut once_findings);
        assert_eq!(once_findings[0].verify.len(), 2);
        if !once_findings[0].facts.base.messages.verify.is_empty() {
            assert_eq!(once_findings[0].facts.base.messages.verify.len(), 2);
            assert_eq!(once_findings[0].facts.base.messages.verify[0].render(), once_findings[0].verify[0]);
            assert_eq!(once_findings[0].facts.base.messages.verify[1].render(), once_findings[0].verify[1]);
        }

        // 2. Policy::Creation overwrites fix.summary: stale recorded fix_summary must not survive.
        let mut creation_f = f.clone();
        creation_f.inactive = true;
        let mut creation_findings = vec![creation_f];
        Rule(Policy::Creation).refine_fixture(&s, &mut creation_findings);
        if let Some(recorded) = &creation_findings[0].facts.base.messages.fix_summary {
            assert_eq!(recorded.render(), creation_findings[0].fix.as_ref().unwrap().summary);
        }

        // 3. Policy::Verification replaces verify wholesale: stale recorded verify must not survive.
        let mut verify_f = f.clone();
        verify_f.inactive = true;
        let mut verify_findings = vec![verify_f];
        Rule(Policy::Verification).refine_fixture(&s, &mut verify_findings);
        if let Some(recorded) = verify_findings[0].facts.base.messages.verify.first() {
            assert_eq!(recorded.render(), verify_findings[0].verify[0]);
        }

        // 4. Policy::IndexWork wraps fix.summary and replaces verify: recorded messages must stay aligned or clear.
        let mut work_findings = vec![f.clone()];
        Rule(Policy::IndexWork).refine_fixture(&s, &mut work_findings);
        if let Some(recorded) = &work_findings[0].facts.base.messages.fix_summary {
            assert_eq!(recorded.render(), work_findings[0].fix.as_ref().unwrap().summary);
        }
        if let Some(recorded) = work_findings[0].facts.base.messages.verify.first() {
            assert_eq!(recorded.render(), work_findings[0].verify[0]);
        }

        // 5. Policy::Gone replaces fix.summary and verify wholesale.
        s.workload.as_mut().unwrap().queries[0].text = "UPDATE shop.gone_table SET x = 1".into();
        s.workload.as_mut().unwrap().queries[0].plan = None;
        let mut gone_findings = vec![f];
        Rule(Policy::Gone).refine_fixture(&s, &mut gone_findings);
        if let Some(recorded) = &gone_findings[0].facts.base.messages.fix_summary {
            assert_eq!(recorded.render(), gone_findings[0].fix.as_ref().unwrap().summary);
        }
        if let Some(recorded) = gone_findings[0].facts.base.messages.verify.first() {
            assert_eq!(recorded.render(), gone_findings[0].verify[0]);
        }
    }
}
