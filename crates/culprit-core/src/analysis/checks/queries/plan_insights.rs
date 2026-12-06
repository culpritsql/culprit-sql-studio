//! Bind admitted plan insights and catalog qualification to the portable grouped-finding check.

use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use crate::analysis::support::check_query_plan;
use crate::plan::{PlanRuleId, PortablePlanRule};
use crate::{EngineAccess, Finding, PlanKind, QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Contributions, Scan};
use culprit_checks::plan_insights::{PlanInsightReading, PlanInsightsDiagnosis};
use culprit_model::finding::{Category, CheckInfo, FindingCause};
use culprit_model::{Capability, CheckId, FindingId, SnapshotBase, t};
use culprit_mssql_portable::plan::MssqlPlanRule;
use culprit_plans::insights::PlanInsight;

const ID: &str = "plan-insights";

/// Rules whose findings other checks already produce, with the evidence and wording users know. A plan's own
/// missing-index request isn't one of them: `missing-index` reads the server's list of requests, which a restart
/// empties, so the plan's request is a finding of its own until refine finds a `missing-index` or `filtered-scan`
/// finding for the same table and key ("a plan's index request is the finding for its table and key").
const COVERED: &[PlanRuleId] = &[
    MssqlPlanRule::ImplicitConversion.id(),
    PortablePlanRule::Spill.id(),
    PortablePlanRule::NoJoinPredicate.id(),
    MssqlPlanRule::MissingStatistics.id(),
    PortablePlanRule::ScanFilter.id(),
];

/// Queries below this share of database time aren't worth a finding, however odd their plan.
pub(crate) use culprit_checks::plan_insights::MIN_SHARE;

/// The engine's own verdict, shown on a plan without costs to say how much it matters (SQLite builds an index for itself
/// on every run): Low on the plan alone, weighed here by the statement's share of database time.
const AUTOMATIC_INDEX: PlanRuleId = PlanRuleId::from_static("automatic-index");

pub fn plan_insights_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.plan_insights.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.btree_duplicate_or_fk),
        requires: vec![Capability::QueryPlans],
        description: t!("check.plan_insights.info.description"),
    }
}

fn insight_subject_key(rule: &PlanRuleId, target: &str) -> String {
    format!("{rule}:{target}")
}

pub(crate) fn automatic_index_finding_id(table: &str) -> Option<crate::FindingId> {
    let key = insight_subject_key(&AUTOMATIC_INDEX, &table.to_ascii_lowercase());
    FindingId::new(&CheckId::parse(ID).ok()?, &key).ok()
}

check!(
    PlanInsightsCheck: plan_insights_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::CapturedPlans)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> PlanInsightsDiagnosis {
    let positions = crate::analysis::portable::application_query_positions(source);
    bind_for(source, base, positions, Some(EngineAccess::admitted(source.engine())))
}

fn bind_for(
    source: crate::ResolvedSnapshot<'_>,
    base: &SnapshotBase,
    positions: impl IntoIterator<Item = usize>,
    context: Option<EngineAccess>,
) -> PlanInsightsDiagnosis {
    let snapshot = source.wire();
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let mut readings = Vec::new();
    let workload = snapshot.workload.as_ref();
    for position in positions {
        let q = &snapshot.queries()[position];
        if !workload.is_some_and(|workload| culprit_checks::plan_insights::material_plan_share(workload, q)) {
            continue;
        }
        let Some(input) = check_query_plan(q, Some(plans)) else { continue };
        let view = input.admitted_view();
        let plan = view.wire();
        for (insight, plan_share) in
            crate::analysis::views::plan_advice::catalog_insights_with_shares(snapshot, q, view, context)
        {
            if COVERED.contains(&insight.rule) {
                continue;
            }
            let step = insight.nodes.first().copied().filter(|_| !whole_plan(plan, &insight));
            let object =
                plan.nodes().into_iter().find(|node| Some(node.id) == step).and_then(|node| node.object.clone());
            let cause = match &insight.rule {
                rule if [PortablePlanRule::NonSargable.id(), PortablePlanRule::LeadingWildcard.id()].contains(rule) => {
                    Some(FindingCause::PredicateRewrite)
                }
                rule if [PortablePlanRule::BigSort.id(), PlanRuleId::from_static("temp-table-sort")].contains(rule) => {
                    Some(FindingCause::Sort)
                }
                rule if *rule == PortablePlanRule::Spill.id() => Some(FindingCause::Spill),
                rule if *rule == MssqlPlanRule::MissingIndexHint.id() => Some(FindingCause::IndexRequest),
                rule if *rule == AUTOMATIC_INDEX => Some(FindingCause::AutomaticIndex),
                _ => None,
            };
            let table_gone = culprit_plans::insights::table_gone(plan, &insight).is_some();
            readings.push(PlanInsightReading {
                position,
                insight,
                plan_share,
                step,
                object,
                cause,
                table_gone,
                actual: plan.kind == PlanKind::Actual,
                weighed: plan.weighed(),
            });
        }
    }
    PlanInsightsDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), readings),
        crate::analysis::support::query_handle_of,
        crate::analysis::plan_rule_labels::label,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

/// Rebuild a group from selected statements while retaining the whole workload denominator.
pub(crate) fn plan_insights_for_queries<'a>(
    snapshot: &'a Snapshot,
    queries: impl IntoIterator<Item = &'a QueryStat>,
    engine: Option<EngineAccess>,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<Finding> {
    let rebuild = || -> crate::Result<Vec<Finding>> {
        let Some(plans) = plans else { return Ok(Vec::new()) };
        let source = crate::ResolvedSnapshot::resolve(snapshot, plans.roster())?;
        let source_workload = snapshot.queries();
        let positions =
            queries.into_iter().filter_map(|query| source_workload.iter().position(|row| std::ptr::eq(row, query)));
        let inputs = crate::analysis::portable::ScanInputs::new(source)?;
        let contributions = Contributions::default();
        let scan = inputs.scan(&contributions)?;
        let diagnosis = bind_for(source, scan.base(), positions, engine);
        crate::analysis::checks::findings_from_diagnosis(source, &scan, &diagnosis)
    };
    rebuild().unwrap_or_default()
}

#[cfg(test)]
fn plan_insights(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&PlanInsightsCheck, snapshot)
}

/// Rules about the whole plan that weigh it by a time of their own (compiling it, JIT-compiling it) rather than a share
/// of a step's cost.
const TIMED_WHOLE_PLAN: &[PlanRuleId] = &[PortablePlanRule::SlowCompile.id(), crate::PlanRuleId::from_static("jit")];

/// An insight about the plan as a whole (it runs on one CPU, the optimizer stopped searching, its compile, a grant for
/// the whole run): it points at the plan's root with a rule's own weight, or a time of its own, not at a step whose
/// share of the cost is the problem.
fn whole_plan(plan: &crate::Plan, i: &PlanInsight) -> bool {
    i.nodes.first() == Some(&plan.root.id) && (i.fixed_weight || TIMED_WHOLE_PLAN.contains(&i.rule))
}

#[cfg(test)]
mod tests {
    use super::{
        AUTOMATIC_INDEX, COVERED, Capability, Category, CheckId, CheckInfo, Contributed, Contributions, EngineAccess,
        Evidence, Finding, FindingCause, FindingId, ID, MIN_SHARE, MssqlPlanRule, PlanInsight, PlanInsightReading,
        PlanInsightsCheck, PlanInsightsDiagnosis, PlanKind, PlanRuleId, PortablePlanRule, QueryMeasure, QueryStat,
        Scan, Snapshot, SnapshotBase, TIMED_WHOLE_PLAN, bind, bind_for, check_query_plan, insight_subject_key,
        plan_insights, plan_insights_info, run, t, whole_plan,
    };

    fn report(name: &str) -> crate::Report {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(name);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn findings_are_complete_capped_and_not_duplicated() {
        for name in ["mssql-demo.report.json", "pg-demo.report.json", "mysql-demo.report.json"] {
            let snapshot = report(name).snapshot;
            let found = plan_insights(&snapshot);
            for f in &found {
                assert!(f.id.starts_with("plan-insights:"));
                assert!(!COVERED.iter().any(|c| f.id.starts_with(&format!("plan-insights:{c}:"))), "{name}: {}", f.id);
                assert!(f.fix.is_some() && f.verify.len() == 2 && !f.queries.is_empty(), "{name}: {}", f.id);
                assert!(f.impact.db_time_share.is_some());
            }
            let mut ids: Vec<&str> = found.iter().map(|f| f.id.as_str()).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), found.len(), "{name}: one finding per problem and table");
        }
    }

    #[test]
    fn an_insight_about_the_whole_plan_names_no_step() {
        // Query 263 runs on one CPU (MaxDOPSetToOne): the plan's root it points at isn't where the problem is.
        let snapshot = report("mssql-demo.report.json").snapshot;
        let found = plan_insights(&snapshot);
        let blocked = found
            .iter()
            .find(|f| f.id.starts_with("plan-insights:parallelism-blocked:"))
            .unwrap_or_else(|| panic!("{:?}", found.iter().map(|f| &f.id).collect::<Vec<_>>()));
        assert_eq!(blocked.id, "plan-insights:parallelism-blocked:query-263");
        assert!(blocked.queries.iter().all(|r| r.plan_node.is_none()), "{:?}", blocked.queries);
        // A rule about a step still names it.
        assert!(
            found.iter().filter(|f| !f.id.contains(":parallelism-blocked:")).all(|f| f.queries[0].plan_node.is_some())
        );
    }

    #[test]
    fn a_material_query_keeps_native_access_and_output_estimates_separate_in_its_finding() {
        use crate::plan_facts::{PlanAccessRows, RelationalInput, RelationalInputKind, RelationalInputProvenance};
        use crate::{NodeKind, PlanFacts, PlanNode, PlanNodeFacts, Properties};

        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
        let mut query = crate::analysis::support::tests::sample();
        query.text = "SELECT value FROM @input WHERE value > 0".into();
        query.executions = 100_000.0;
        query.mean_time_ms = 400.0;
        query.total_time_ms = query.executions * query.mean_time_ms;
        query.plan = Some(
            crate::Plan::new(crate::PortablePlan {
                facts: PlanFacts { elapsed_ms: Some(400.0), ..Default::default() },
                view: None,
                engine: crate::engine_ids::MSSQL,
                kind: PlanKind::Actual,
                statement: Some(query.text.clone()),
                total_cost: 100.0,
                root: PlanNode {
                    names: Default::default(),
                    facts: PlanNodeFacts {
                        access_rows: PlanAccessRows::new(Some(100.0), Some(10_000.0)),
                        relational_input: Some(RelationalInput {
                            kind: RelationalInputKind::TableValuedParameter,
                            provenance: RelationalInputProvenance::NativeParameterMetadata,
                        }),
                        ..Default::default()
                    },
                    id: 7,
                    kind: NodeKind::Scan,
                    op: "Table Scan".into(),
                    detail: None,
                    object: Some("@input".into()),
                    index: None,
                    seek_predicate: None,
                    predicate: None,
                    est_rows: 100.0,
                    est_executions: 1.0,
                    act_rows: Some(100.0),
                    act_executions: Some(1.0),
                    rows_read: Some(10_000.0),
                    table_rows: None,
                    subtree_cost: 100.0,
                    self_cost: 100.0,
                    act_time_ms: None,
                    runtime: None,
                    warnings: vec![],
                    props: Properties::new(),
                    children: vec![],
                },
                warnings: vec![],
                index_hints: vec![],
                props: Properties::new(),
                raw: None,
                insights: None,
            })
            .unwrap(),
        );
        let workload = snapshot.workload.as_mut().unwrap();
        workload.total_time_ms = query.total_time_ms;
        workload.queries = vec![query];

        let found = plan_insights(&snapshot);
        let finding = found
            .iter()
            .find(|finding| finding.id == "plan-insights:relational-input-access:@input")
            .expect("the real plan-insights check retains underestimated accessed work");
        assert_eq!(finding.queries.len(), 1);
        assert_eq!(finding.queries[0].id, "1");
        assert_eq!(finding.queries[0].plan_node, Some(7));
        assert!(finding.fix.as_ref().unwrap().sql.is_none());
        assert!(finding.summary.contains(&t!("insight.relational_input.access_and_selectivity")));
        assert!(finding.summary.contains(&t!(
            "insight.relational_input_access.output_counts",
            estimated = "100",
            actual = "100"
        )));
        assert!(!found.iter().any(|finding| finding.id.starts_with("plan-insights:misestimate:")));
    }
}
