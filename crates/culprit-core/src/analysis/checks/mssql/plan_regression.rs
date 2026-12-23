//! Register SQL Server's Query Store regression diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_mssql::workload_advice::plan_regression::PlanRegression;

check!(PlanRegressionCheck: culprit_mssql::workload_advice::plan_regression::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&PlanRegression::bind(context.base()))
}

#[cfg(test)]
mod tests {
    use super::{PlanRegression, run};
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::t;
    use culprit_mssql::plan_replacement::{recovery_problem, replaced_plan};

    fn plan_regression_timeline(snapshot: &Snapshot) -> culprit_model::finding::PlanTimelineWording {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let resolved = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let contributions = inputs.contributions(culprit_check_kit::Contributions::default()).unwrap();
        let scan = culprit_checks::open_scan(
            &roster,
            inputs.base(),
            &contributions,
            crate::engines::builtin_analysis_policies(),
        )
        .unwrap();
        let mut findings = run(&crate::analysis::checks::context::CheckContext::new(resolved, &scan).unwrap()).unwrap();
        findings.iter_mut().find(|f| f.id == "plan-regression:8").unwrap().facts.plan_timeline.take().unwrap()
    }

    /// The SQL Server demo's query 8, its plan 8 replaced by a 6.7× slower plan 47, and no timeline.
    fn replaced() -> Snapshot {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
        let w = s.workload.as_mut().unwrap();
        let q = w.queries.iter_mut().find(|q| q.id == "8").unwrap();
        q.plans = [
            ("8", 200.0, 9.0, "2026-10-11T07:44:00Z", "2026-10-11T10:44:00Z"),
            ("47", 100.0, 60.0, "2026-10-11T10:46:00Z", "2026-10-11T12:13:00Z"),
        ]
        .map(|(id, runs, mean, first, last)| {
            serde_json::from_value(serde_json::json!({
                "id": id, "executions": runs, "total_time_ms": runs * mean, "mean_time_ms": mean,
                "first_seen": first, "last_seen": last, "is_forced": false
            }))
            .unwrap()
        })
        .to_vec();
        q.executions = 300.0;
        q.total_time_ms = 200.0 * 9.0 + 100.0 * 60.0;
        q.mean_time_ms = q.total_time_ms / q.executions;
        q.trend = None;
        w.total_time_ms = w.queries.iter().map(|q| q.total_time_ms).sum();
        s
    }

    #[test]
    fn only_the_engine_that_owns_the_retained_measurement_can_confirm_plan_recovery() {
        let mut report: crate::Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.report.json")).unwrap();
        report.snapshot = replaced();
        let workload = report.snapshot.workload.as_mut().unwrap();
        workload.queries.iter_mut().find(|query| query.id == "8").unwrap().plans.truncate(1);
        let baseline = culprit_model::reports::digest::PlanBaseline {
            query: "8".into(),
            mean_ms: 9.0,
            observed_until: "2026-10-11T07:41:00Z".into(),
        };
        let check = culprit_mssql::workload_advice::plan_regression::ID;
        let problem = |report: &crate::Report| {
            report.finding_absence_problem_with_baseline("plan-regression:8", check, &["8"], Some(&baseline))
        };
        assert_eq!(problem(&report), None, "fresh fast runs establish recovery for this owner");
        for engine in culprit_portable_roster::builtin_roster().engines() {
            report.snapshot.server.engine = engine.id();
            assert_eq!(
                problem(&report).is_none(),
                engine.id() == culprit_portable_roster::engine_ids::MSSQL,
                "unexpected recovery for {:?}",
                engine.id()
            );
        }
    }

    #[test]
    fn missing_workload_leaves_plan_recovery_unverified_in_the_requested_language() {
        let mut snapshot = replaced();
        snapshot.workload = None;
        let baseline = culprit_model::reports::digest::PlanBaseline {
            query: "8".into(),
            mean_ms: 9.0,
            observed_until: "2026-10-11T12:13:00Z".into(),
        };
        let reason = |language| {
            culprit_model::i18n::scope(language, || {
                recovery_problem(&baseline, snapshot.workload.as_ref(), &snapshot.sources).unwrap()
            })
        };
        assert_eq!(
            reason("en"),
            "Fresh, sufficiently sampled plan runs have not established recovery against the earlier fast-plan baseline."
        );
        assert_ne!(reason("de"), reason("en"));
    }

    #[test]
    fn a_replacement_needs_distinct_plan_ids_and_chronological_intervals() {
        let baseline = replaced();
        let query = baseline.workload.as_ref().unwrap().queries.iter().find(|query| query.id == "8").unwrap();
        assert!(replaced_plan(query.workload_plans()).is_some());
        let mut same = query.clone();
        same.plans[1].id = same.plans[0].id.clone();
        assert!(replaced_plan(same.workload_plans()).is_none());
        for index in 0..query.plans.len() {
            let mut changed = query.clone();
            let plan = &mut changed.plans[index];
            std::mem::swap(&mut plan.first_seen, &mut plan.last_seen);
            assert!(replaced_plan(changed.workload_plans()).is_none());
        }
    }

    #[test]
    fn ambiguous_tables_are_not_proof_a_regressed_plan_read_a_dropped_table() {
        let mut snapshot = replaced();
        let mut alias = snapshot.tables.iter().find(|t| t.name == "orders").unwrap().clone();
        alias.name = "ORDERS".into();
        snapshot.tables.push(alias);
        let roster = culprit_portable_roster::builtin_roster();
        for _ in 0..2 {
            let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
            let slots = inputs.contributions(culprit_check_kit::Contributions::default()).unwrap();
            let scan =
                culprit_checks::open_scan(&roster, inputs.base(), &slots, crate::engines::builtin_analysis_policies())
                    .unwrap();
            let findings = run(&crate::analysis::checks::context::CheckContext::new(resolved, &scan).unwrap()).unwrap();
            let regression = findings.iter().find(|f| f.id == "plan-regression:8").unwrap();
            assert!(regression.facts.nothing_to_check.is_none());
            snapshot.tables.reverse();
        }
    }

    #[test]
    fn unforced_advice_requires_native_false_for_both_observed_plans() {
        let baseline = replaced();
        let query = baseline.workload.as_ref().unwrap().queries.iter().find(|query| query.id == "8").unwrap();
        assert!(replaced_plan(query.workload_plans()).is_some());
        for index in 0..query.plans.len() {
            for unknown_or_forced in [None, Some(true)] {
                let mut changed = query.clone();
                changed.plans[index].is_forced = unknown_or_forced;
                assert!(replaced_plan(changed.workload_plans()).is_none());
            }
        }
    }

    // Another finding tells the plan change from its facts: of this query, or naming it among several.
    #[test]
    fn another_finding_tells_the_plan_change_from_its_facts() {
        let report = {
            let snapshot = replaced();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let f = report.findings.iter().find(|f| f.id == "plan-regression:8").expect("plan 47 replaced plan 8");
        let wording = plan_regression_timeline(&report.snapshot);
        let this = wording.single_query;
        assert!(this.starts_with("Query Store saw this query run with plan 8 at 9 ms"), "{this}");
        assert!(f.summary.contains(&this), "{}", f.summary);
        let named = wording.named_query;
        assert_eq!(named, this.replacen("this query", "query 8", 1));
        let french = culprit_model::i18n::scope("fr", || plan_regression_timeline(&report.snapshot)).named_query;
        assert!(french.starts_with("Query Store a vu la requête 8 s’exécuter avec le plan 8"), "{french}");
    }
    #[test]
    fn plan_correction_requires_one_observed_actual_state() {
        use crate::analysis::portable::ScanInputs;
        use culprit_mssql::workload_advice::{AutomaticTuningOption, TuningAdvice};

        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mut snapshot = replaced();
        let mut observed = |options| {
            snapshot.mssql_mut().unwrap().tuning =
                Some(TuningAdvice { automatic_tuning: options, ..Default::default() });
            let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            let inputs = ScanInputs::new(source).unwrap();
            let contributions = inputs.contributions(Default::default()).unwrap();
            inputs.scan(&contributions).unwrap().automatic_plan_correction()
        };
        let option = |name: &str, desired: &str, actual: &str| AutomaticTuningOption {
            name: name.into(),
            desired: desired.into(),
            actual: actual.into(),
            reason: None,
        };
        let on = option("force_last_good_plan", "OFF", "on");
        let off = option("FORCE_LAST_GOOD_PLAN", "ON", "OFF");
        let unrelated = option("CREATE_INDEX", "ON", "ON");
        assert_eq!(observed(vec![unrelated.clone()]), None);
        assert_eq!(observed(vec![on.clone()]), Some(true));
        assert_eq!(observed(vec![unrelated, off.clone()]), Some(false));
        assert_eq!(observed(vec![option("FORCE_LAST_GOOD_PLAN", "ON", "UNKNOWN")]), None);
        assert_eq!(observed(vec![on.clone(), off.clone()]), None);
        assert_eq!(observed(vec![off, on]), None);
    }

    #[test]
    fn registered_plan_and_tuning_roles_agree_across_live_replay_and_portable_checks() {
        use crate::analysis::Pipeline;
        use crate::analysis::portable::ScanInputs;
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        use crate::synthesis_report::RetainedReportParts;
        use culprit_check_kit::Contributions;
        use culprit_model::finding::{FindingRole, FixActionKind};
        use culprit_mssql::workload_advice::{TuningAdvice, TuningRecommendation};
        use culprit_mssql_portable::reports::tuning::QueryStoreScope;

        let mut snapshot = replaced();
        let recommendation = TuningRecommendation {
            kind: "FORCE_LAST_GOOD_PLAN".into(),
            state: Some("Active".into()),
            query_id: Some("7".into()),
            recommended_plan_id: Some("815".into()),
            estimated_gain: Some(0.73),
            script: Some("EXEC raw_native_plan_script".into()),
            ..Default::default()
        };
        snapshot.mssql_mut().unwrap().tuning = Some(TuningAdvice {
            plan_scope: QueryStoreScope::Local,
            automatic_tuning: vec![culprit_mssql::workload_advice::AutomaticTuningOption {
                name: "FORCE_LAST_GOOD_PLAN".into(),
                desired: "ON".into(),
                actual: "ON".into(),
                reason: None,
            }],
            recommendations: vec![recommendation.clone(), recommendation],
            ..Default::default()
        });
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&snapshot.server.engine).unwrap();
        let engines = culprit_model::CheckEngines::Admitted(&roster);
        let kit_ids = crate::analysis::checks::builtins().map(|slot| slot.info_in(engines).id).collect::<Vec<_>>();
        for id in ["plan-regression", "tuning-advice"] {
            assert_eq!(kit_ids.iter().filter(|registered| registered.as_str() == id).count(), 1);
        }
        let supplied = Contributions::default();
        let pipeline = Pipeline::builtin();
        let live = pipeline.run_with_contributions(snapshot.clone(), &roster, engine, &supplied).unwrap();
        let retained = culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot: snapshot.clone(), roster: &roster, owner: engine, contributions: &supplied },
            |input| pipeline.build(input),
        )
        .unwrap();
        for (id, role) in
            [("plan-regression:8", FindingRole::PlanRegression), ("tuning-advice:force:7", FindingRole::TuningAdvice)]
        {
            let findings = |report: &crate::Report| {
                report
                    .findings
                    .iter()
                    .filter(|finding| finding.id == id)
                    .map(|finding| serde_json::to_value(finding).unwrap())
                    .collect::<Vec<_>>()
            };
            let shown = findings(&live);
            assert_eq!(shown.len(), 1, "{id}");
            assert_eq!(shown, findings(&retained));
            let finding = live.findings.iter().find(|finding| finding.id == id).unwrap();
            assert_eq!(finding.facts.refine_role, Some(role));
            assert_eq!(finding.facts.fix_kind, Some(FixActionKind::PinPlan));
            assert!(finding.facts.focuses_plan_view);
            let fix = finding.fix.as_ref().unwrap();
            assert!(fix.summary.contains(&t!("check.tuning_advice.hand_forcing_note")));
            assert!(!crate::test_support::granted_fix(&live.snapshot, fix).unwrap().contains("raw_native_plan_script"));
        }
        let live_regression = live.findings.iter().find(|finding| finding.id == "plan-regression:8").unwrap();
        assert_eq!(live_regression.facts.plan_baseline.as_ref().unwrap().mean_ms, 9.0);
        assert!(live_regression.facts.plan_timeline.is_none(), "assembled reports keep only final wording");

        let resolved = crate::ResolvedSnapshot::open(&live.snapshot, &roster, engine).unwrap();
        let inputs = ScanInputs::new(resolved).unwrap();
        let slots = inputs.contributions(supplied).unwrap();
        let scan =
            culprit_checks::open_scan(&roster, inputs.base(), &slots, crate::engines::builtin_analysis_policies())
                .unwrap();
        let regression = PlanRegression::bind(inputs.base());
        assert!(std::ptr::eq(
            crate::analysis::checks::KitCheck::declaration(&super::PlanRegressionCheck),
            culprit_check_kit::Diagnosis::declaration(&regression),
        ));
        let catalog = crate::analysis::indexes::diagnosis::admitted_catalog(resolved, &scan).unwrap();
        let optimizer = super::super::optimizer_inputs(resolved, catalog).unwrap();
        let advice = culprit_mssql::workload_advice::tuning::TuningCheck::bind(optimizer);
        let portable = culprit_checks::analyze(&scan, &roster, &[&regression, &advice]).unwrap();
        assert_eq!(portable.iter().filter(|f| f.id == "tuning-advice:force:7").count(), 1);
        let owner_facts = &portable.iter().find(|f| f.id == "plan-regression:8").unwrap().facts;
        assert!(owner_facts.plan_change.is_some());
        assert_eq!(owner_facts.plan_baseline, live_regression.facts.plan_baseline);

        let copy = live.snapshot.checked_pair().unwrap();
        let other_scan =
            culprit_checks::open_scan(&roster, copy.base(), &slots, crate::engines::builtin_analysis_policies())
                .unwrap();
        assert!(culprit_checks::analyze(&other_scan, &roster, &[&regression]).is_err());
        assert!(culprit_checks::analyze(&other_scan, &roster, &[&advice]).is_err());
    }
}
