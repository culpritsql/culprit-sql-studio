//! Bind admitted plan insights and catalog qualification to the portable grouped-finding check.

use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::check_query_plan;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Contributions, Scan};
use culprit_checks::plan_insights::{PlanInsightReading, PlanInsightsDiagnosis};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId, SnapshotBase, engine_access::EngineAccess, t};

const ID: &str = "plan-insights";

/// Queries below this share of database time aren't worth a finding, however odd their plan.
pub(crate) use culprit_checks::plan_insights::MIN_SHARE;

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
        readings.extend(PlanInsightReading::from_plan(
            source.engine(),
            source.policies(),
            position,
            input.wire().portable(),
            || {
                crate::analysis::plan_advice::catalog_insights_with_shares_in(
                    snapshot,
                    q,
                    input.admitted_view(),
                    context,
                    source.policies(),
                )
            },
        ));
    }
    PlanInsightsDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), readings),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

/// Rebuild a group from selected statements while retaining the whole workload denominator.
pub(crate) fn plan_insights_for_positions(
    snapshot: &Snapshot,
    positions: impl IntoIterator<Item = usize>,
    engine: Option<EngineAccess>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<Finding> {
    let rebuild = || -> culprit_model::error::Result<Vec<Finding>> {
        let Some(plans) = plans else { return Ok(Vec::new()) };
        let source = crate::ResolvedSnapshot::resolve(snapshot, plans.roster())?;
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

#[cfg(test)]
mod tests {
    use super::{plan_insights, t};
    use culprit_model::{PlanRuleId, PortablePlanRule, plan::PlanKind};
    use culprit_mssql_portable::plan::MssqlPlanRule;

    const COVERED: &[PlanRuleId] = &[
        MssqlPlanRule::ImplicitConversion.id(),
        PortablePlanRule::Spill.id(),
        PortablePlanRule::NoJoinPredicate.id(),
        MssqlPlanRule::MissingStatistics.id(),
        PortablePlanRule::ScanFilter.id(),
    ];

    fn report(name: &str) -> crate::Report {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(name);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn only_the_owner_can_assign_native_finding_roles() {
        use culprit_check_kit::plan_rule_labels::InsightRole;
        use culprit_model::finding::FindingCause;
        use culprit_mysql_portable::plan::MysqlPlanRule;
        use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};
        use culprit_postgres_portable::plan::PostgresPlanRule;
        use culprit_sqlite_portable::plan::SqlitePlanRule;

        let roster = culprit_portable_roster::builtin_roster();
        let policies = crate::engines::builtin_analysis_policies();
        let native = [
            (MSSQL, MssqlPlanRule::KeyLookups.id(), InsightRole::KeyLookup),
            (MSSQL, MssqlPlanRule::ImplicitConversion.id(), InsightRole::Covered),
            (MSSQL, MssqlPlanRule::MissingIndexHint.id(), InsightRole::Cause(FindingCause::IndexRequest)),
            (MYSQL, MysqlPlanRule::TemporarySort.id(), InsightRole::Cause(FindingCause::Sort)),
            (POSTGRES, PostgresPlanRule::Jit.id(), InsightRole::TimedRoot),
            (SQLITE, SqlitePlanRule::AutomaticIndex.id(), InsightRole::Cause(FindingCause::AutomaticIndex)),
        ];
        for engine in roster.engines() {
            let policy = policies.plan_for_engine(engine);
            for (owner, id, role) in &native {
                assert_eq!(
                    policy.insight(id).map(|rule| rule.role),
                    (engine.id() == *owner).then_some(*role),
                    "{engine:?} {id}",
                );
            }
            if [CLICKHOUSE, YUGABYTE].contains(&engine.id()) {
                assert!(policy.insight_rules.is_empty());
            }
            for rule in policy.insight_rules {
                assert_eq!(policy.insight(&rule.id).unwrap().role, rule.role);
            }
            assert_eq!(policy.insight(&PortablePlanRule::SlowCompile.id()).unwrap().role, InsightRole::TimedRoot);
            assert_eq!(policy.insight(&PortablePlanRule::Spill.id()).unwrap().role, InsightRole::Covered);
            assert!(policy.insight(&PlanRuleId::from_static("unregistered")).is_none());
        }
    }

    #[test]
    fn a_foreign_plan_never_reaches_catalog_qualification_and_undeclared_rules_are_silent() {
        use culprit_portable_roster::engine_ids::{MSSQL, MYSQL};

        let snapshot = report("mssql-demo.report.json").snapshot;
        let (plan, example) = snapshot
            .queries()
            .iter()
            .find_map(|query| {
                let plan = query.plan.as_ref()?;
                Some((plan.portable(), plan.insights.as_ref()?.items.first()?.clone()))
            })
            .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let policies = crate::engines::builtin_analysis_policies();
        let foreign = roster.require(&MYSQL).unwrap();
        assert_eq!(
            super::PlanInsightReading::from_plan(foreign, policies, 0, plan, || {
                panic!("a foreign plan cannot access the scan catalog")
            })
            .count(),
            0
        );

        let owner = roster.require(&MSSQL).unwrap();
        let count = |rule| {
            let mut item = example.clone();
            item.rule = rule;
            super::PlanInsightReading::from_plan(owner, policies, 0, plan, || vec![(item, None)]).count()
        };
        assert_eq!(count(MssqlPlanRule::KeyLookups.id()), 1);
        assert_eq!(count(MssqlPlanRule::ImplicitConversion.id()), 0);
        assert_eq!(count(culprit_mysql_portable::plan::MysqlPlanRule::TemporarySort.id()), 0);
        assert_eq!(count(PlanRuleId::from_static("unregistered")), 0);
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
        use culprit_model::plan::facts::{
            PlanAccessRows, RelationalInput, RelationalInputKind, RelationalInputProvenance,
        };
        use culprit_model::{
            Properties,
            plan::{
                NodeKind, PlanNode,
                facts::{PlanFacts, PlanNodeFacts},
            },
        };

        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let mut query = crate::analysis::support::tests::sample();
        query.text = "SELECT value FROM @input WHERE value > 0".into();
        query.executions = 100_000.0;
        query.mean_time_ms = 400.0;
        query.total_time_ms = query.executions * query.mean_time_ms;
        query.plan = Some(
            culprit_portable_roster::BuiltinPlan::new(culprit_model::plan::PortablePlan {
                facts: PlanFacts { elapsed_ms: Some(400.0), ..Default::default() },
                view: None,
                engine: culprit_portable_roster::engine_ids::MSSQL,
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
