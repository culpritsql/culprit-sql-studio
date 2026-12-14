//! Bind the owner diagnosis to resolved plan and workload evidence without moving Core's report union.

use crate::analysis::checks::queries::*;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{evidence::severity_for_recent_time, settings::parse_epoch_seconds};
use culprit_model::reports::digest::PlanBaseline;
use culprit_model::{
    Capability,
    finding::{Category, CheckInfo},
    plan::NodeKind,
    t,
};
use culprit_mssql::workload_advice::plan_regression::{self as owner, Measurement, PlanRegression};

pub fn plan_regression_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let _ = engines;
    CheckInfo {
        id: culprit_model::CheckId::parse("plan-regression").expect("declared check ID"),
        title: t!("check.plan_regression.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![Capability::IntervalHistory],
        description: t!("check.plan_regression.info.description"),
    }
}

check!(
    PlanRegressionCheck: plan_regression_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::PlanVariants)],
);

pub(crate) fn bind<'s>(
    source: crate::ResolvedSnapshot<'s>,
    base: &'s culprit_model::SnapshotBase,
) -> PlanRegression<'s> {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let measurements =
        app_queries_in(snapshot, access).filter_map(|query| measurement(snapshot, query, plans)).collect();
    PlanRegression::bind(base, measurements)
}

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    if source.engine().id() != culprit_portable_roster::engine_ids::MSSQL {
        return Ok(Vec::new());
    }
    let diagnosis = bind(source, scan.base());
    let findings = culprit_checks::analyze(scan, source.roster(), &[&diagnosis])?;
    Ok(findings
        .into_iter()
        .map(|finding| {
            let baseline = finding.facts.plan_change.as_ref().and_then(|change| {
                let (mean_ms, at) = diagnosis.baseline(&finding.subject.name, change)?;
                Some(PlanBaseline { query: finding.subject.name.clone(), mean_ms, observed_until: at.into() })
            });
            let mut finding = Finding::from(finding);
            finding.facts.plan_baseline = baseline;
            finding
        })
        .collect())
}

fn plan_run(plan: &PlanVariant) -> culprit_mssql::plan_replacement::PlanRun<'_> {
    culprit_mssql::plan_replacement::PlanRun {
        executions: plan.executions,
        cpu_time_ms: plan.cpu_time_ms,
        logical_reads: plan.logical_reads,
        first_seen: plan.first_seen.as_deref(),
        last_seen: plan.last_seen.as_deref(),
        is_forced: plan.is_forced,
        mean_time_ms: plan.mean_time_ms,
    }
}

fn replaced_plan(query: &QueryStat) -> Option<(&PlanVariant, &PlanVariant)> {
    culprit_mssql::plan_replacement::replaced_plan(query.workload_plans(), owner::PLAN_MIN_RUNS, plan_run)
}

fn portable_plan(plan: &PlanVariant) -> owner::Plan<'_> {
    owner::Plan {
        id: &plan.id,
        mean_time_ms: plan.mean_time_ms,
        executions: plan.executions,
        first_seen: plan.first_seen.as_deref(),
        last_seen: plan.last_seen.as_deref(),
    }
}

fn measurement<'s>(
    snapshot: &'s Snapshot,
    query: &'s QueryStat,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> Option<Measurement<'s>> {
    let workload = snapshot.workload.as_ref()?;
    let (best, latest) = replaced_plan(query)?;
    let impact = query_impact(snapshot, &[query])?;
    let wasted = (latest.mean_time_ms - best.mean_time_ms) * latest.executions;
    let since = latest.first_seen.as_deref().and_then(parse_epoch_seconds);
    let end = workload.window_end.as_deref().or(Some(snapshot.taken_at.as_str())).and_then(parse_epoch_seconds);
    let graded_amount = match (since, end) {
        (Some(since), Some(end)) => {
            severity_for_recent_time(burst_hours(snapshot, query, (end - since) / 3600.0), latest.total_time_ms, 1.0)
        }
        _ => severity_for_time_of(snapshot, &[query], latest.total_time_ms, 1.0),
    };
    Some(Measurement {
        query: &query.id,
        handle: query_handle_of(query),
        best: portable_plan(best),
        latest: portable_plan(latest),
        share: impact.share,
        latest_share: workload.share_of(latest.total_time_ms, query),
        wasted_share: workload.share_of(wasted, query),
        graded_amount,
        end,
        stopped: crate::analysis::query_stopped(snapshot, query).is_some(),
        gone: table_gone(snapshot, query, Some(plans)),
    })
}

/// A table the statement's plan reads that the catalog no longer has (dropped or renamed since), by its name as the
/// plan writes it. `None` when the scan read no tables at all (the catalog wasn't readable), for temporary tables and
/// table variables, and for a name the plan doesn't qualify with its schema.
fn table_gone(
    snapshot: &Snapshot,
    q: &QueryStat,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Option<String> {
    if snapshot.tables.is_empty() {
        return None;
    }
    let input = check_query_plan(q, plans)?;
    let plan = input.wire();
    if plan.engine != snapshot.server.engine {
        return None;
    }
    plan.nodes().into_iter().filter(|n| matches!(n.kind, NodeKind::Scan | NodeKind::Seek | NodeKind::Lookup)).find_map(
        |n| {
            let (schema, table) = culprit_checks::indexes::filtered_scan::plan_target_in(
                &snapshot.server.database,
                input.policy().plan,
                n,
            )?;
            if table.starts_with(['#', '@']) {
                return None;
            }
            crate::TableStat::lookup(&snapshot.tables, &schema, &table).is_none().then(|| format!("{schema}.{table}"))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{bind, replaced_plan, run};
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::t;

    fn plan_regression_timeline(snapshot: &Snapshot) -> culprit_model::finding::PlanTimelineWording {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let resolved = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let contributions = inputs.contributions(&culprit_check_kit::Contributions::default()).unwrap();
        let scan = culprit_checks::open_scan(&roster, inputs.base(), &contributions).unwrap();
        let mut findings = run(resolved, &scan).unwrap();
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
    fn missing_workload_leaves_plan_recovery_unverified_in_the_requested_language() {
        let mut snapshot = replaced();
        snapshot.workload = None;
        let baseline =
            super::PlanBaseline { query: "8".into(), mean_ms: 9.0, observed_until: "2026-10-11T12:13:00Z".into() };
        let reason = |language| {
            culprit_model::i18n::scope(language, || {
                crate::finding_facts::plan_recovery_problem(&baseline, &snapshot).unwrap()
            })
        };
        assert_eq!(
            reason("en"),
            "Fresh, sufficiently sampled plan runs have not established recovery against the earlier fast-plan baseline."
        );
        #[cfg(feature = "locales")]
        assert_ne!(reason("de"), reason("en"));
    }

    #[test]
    fn a_replacement_needs_distinct_plan_ids_and_chronological_intervals() {
        let baseline = replaced();
        let query = baseline.workload.as_ref().unwrap().queries.iter().find(|query| query.id == "8").unwrap();
        assert!(replaced_plan(query).is_some());
        let mut same = query.clone();
        same.plans[1].id = same.plans[0].id.clone();
        assert!(replaced_plan(&same).is_none());
        for index in 0..query.plans.len() {
            let mut changed = query.clone();
            let plan = &mut changed.plans[index];
            std::mem::swap(&mut plan.first_seen, &mut plan.last_seen);
            assert!(replaced_plan(&changed).is_none());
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
            let slots = inputs.contributions(&culprit_check_kit::Contributions::default()).unwrap();
            let scan = culprit_checks::open_scan(&roster, inputs.base(), &slots).unwrap();
            let findings = run(resolved, &scan).unwrap();
            let regression = findings.iter().find(|f| f.id == "plan-regression:8").unwrap();
            assert!(regression.facts.nothing_to_check.is_none());
            snapshot.tables.reverse();
        }
    }

    #[test]
    fn unforced_advice_requires_native_false_for_both_observed_plans() {
        let baseline = replaced();
        let query = baseline.workload.as_ref().unwrap().queries.iter().find(|query| query.id == "8").unwrap();
        assert!(replaced_plan(query).is_some());
        for index in 0..query.plans.len() {
            for unknown_or_forced in [None, Some(true)] {
                let mut changed = query.clone();
                changed.plans[index].is_forced = unknown_or_forced;
                assert!(replaced_plan(&changed).is_none());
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
        snapshot.tuning = Some(TuningAdvice {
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
        let engines = crate::CheckEngines::Admitted(&roster);
        let kit_ids =
            crate::analysis::checks::builtins().into_iter().map(|slot| slot.info_in(engines).id).collect::<Vec<_>>();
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
        let slots = inputs.contributions(&supplied).unwrap();
        let scan = culprit_checks::open_scan(&roster, inputs.base(), &slots).unwrap();
        let regression = bind(resolved, inputs.base());
        let catalog = crate::analysis::indexes::diagnosis::admitted_catalog(resolved, &scan).unwrap();
        let advice = super::super::tuning_advice::bind(resolved, catalog).unwrap();
        let portable = culprit_checks::analyze(&scan, &roster, &[&regression, &advice]).unwrap();
        assert_eq!(portable.iter().filter(|f| f.id == "tuning-advice:force:7").count(), 1);
        let owner_facts = &portable.iter().find(|f| f.id == "plan-regression:8").unwrap().facts;
        assert!(owner_facts.plan_change.is_some());
        assert_eq!(
            serde_json::to_value(owner_facts).unwrap()["plan_baseline"],
            serde_json::to_value(live_regression.facts.plan_baseline.as_ref().unwrap()).unwrap()
        );

        let copy = live.snapshot.checked_pair().unwrap();
        let other_scan = culprit_checks::open_scan(&roster, copy.base(), &slots).unwrap();
        assert!(culprit_checks::analyze(&other_scan, &roster, &[&regression]).is_err());
        assert!(culprit_checks::analyze(&other_scan, &roster, &[&advice]).is_err());
    }
}
