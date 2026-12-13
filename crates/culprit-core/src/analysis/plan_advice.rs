//! A plan's structural observations, checked against the scan's catalog and measured workload. The shape remains
//! visible when cheap or historical; urgency and executable changes require current supporting evidence.

use culprit_check_kit::index_remedy::{IndexShape, MAX_INCLUDE};
use culprit_check_kit::plan_rule_labels::InsightRole;
use culprit_check_kit::predicate_columns::predicate_columns;
use culprit_checks::indexes::filtered_scan::{plan_target_in, relation_target_in};
use culprit_model::finding::FindingCause;

use crate::analysis::plan_presentation::PlanInput;
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_model::engine_access::{CheckPlans, EngineAccess};
use culprit_model::{Severity, t};
use culprit_model::{i18n::ReportText, message};
use culprit_plans::insights::{PlanInsight, PlanInsights};
use culprit_portable_roster::BuiltinPlan as Plan;

use crate::analysis::{indexes::*, support::*};

pub fn annotate_admitted_plans(
    snapshot: &mut Snapshot,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
) -> culprit_model::error::Result<()> {
    annotate_admitted_plans_with_policies(snapshot, engine, plans, crate::engines::builtin_analysis_policies())
}

pub fn annotate_admitted_plans_with_policies(
    snapshot: &mut Snapshot,
    engine: EngineAccess,
    plans: CheckPlans<'_>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> culprit_model::error::Result<()> {
    annotate(snapshot, Some((engine, plans)), policies)
}

pub(crate) fn plan_input<'a>(
    plan: &'a Plan,
    plans: Option<CheckPlans<'_>>,
) -> culprit_model::error::Result<PlanInput<'a>> {
    if let Some(view) = plans.map(|plans| plans.plan_view(plan)).transpose()?.flatten() {
        return Ok(PlanInput::from_view(view));
    }
    Err(culprit_model::EngineRefusal::InvalidSource.into())
}

fn annotate(
    snapshot: &mut Snapshot,
    admitted: Option<(EngineAccess, CheckPlans<'_>)>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> culprit_model::error::Result<()> {
    let plans = admitted.map(|(_, plans)| plans);
    let engine = admitted.map(|(engine, _)| engine);
    let readings: Vec<_> = snapshot
        .queries()
        .iter()
        .map(|q| {
            check_query_plan(q, plans)
                .map(|plan| {
                    let insights = query_plan_insights_with_policies(snapshot, q, plan, engine, policies);
                    let reads = engine.map(|engine| engine.profile().statement_metrics().reads);
                    let view = crate::analysis::plan_presentation::project_in(
                        plan,
                        reads.map(|reads| (q, reads)),
                        Some(&insights),
                    )?;
                    Ok::<_, culprit_model::error::Error>((insights, view))
                })
                .transpose()
        })
        .collect::<culprit_model::error::Result<_>>()?;
    if let Some(w) = &mut snapshot.workload {
        for (q, reading) in w.queries.iter_mut().zip(readings) {
            if let (Some(p), Some((insights, view))) = (&mut q.plan, reading) {
                store_presentation(p, insights, view)?;
            }
            if let Some(history) = &mut q.plan_history
                && let Some(plan) = &mut history.captured_plan
                && let Ok(input) = plan_input(plan, plans)
            {
                let insights = retained_insights(input, history.note.text());
                let view = crate::analysis::plan_presentation::project_in(input, None, Some(&insights))?;
                store_presentation(plan, insights, view)?;
            }
        }
    }
    Ok(())
}

pub fn present_retained_plan_in(
    plan: &mut Plan,
    note: &str,
    policy: culprit_model::PlanPolicy,
) -> culprit_model::error::Result<()> {
    let input = PlanInput::from_view(crate::engines::PlanView::open(plan, policy)?);
    let insights = retained_insights(input, note);
    let view = crate::analysis::plan_presentation::project_in(input, None, Some(&insights))?;
    store_presentation(plan, insights, view)
}

fn store_presentation(
    plan: &mut Plan,
    insights: PlanInsights,
    view: culprit_model::plan::view::PlanView,
) -> culprit_model::error::Result<()> {
    culprit_checks::plan_advice::store_presentation(plan, insights, view)
}

fn native_statistics_note(
    input: PlanInput<'_>,
    statement: &str,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Option<String> {
    culprit_checks::plan_catalog::statistics_maintenance_note(input.policy(), statement, policies)
}

fn retained_insights(plan: PlanInput<'_>, note: &str) -> PlanInsights {
    let items =
        crate::analysis::plan_presentation::insights_in(plan).map_or_else(|_| Vec::new(), |insights| insights.items);
    culprit_checks::plan_advice::retained_insights_from(items, note)
}

pub fn query_plan_insights_in(
    snapshot: &Snapshot,
    query: &QueryStat,
    input: PlanInput<'_>,
    engine: Option<EngineAccess>,
) -> PlanInsights {
    query_plan_insights_with_policies(snapshot, query, input, engine, crate::engines::builtin_analysis_policies())
}

pub fn query_plan_insights_with_policies(
    snapshot: &Snapshot,
    query: &QueryStat,
    input: PlanInput<'_>,
    engine: Option<EngineAccess>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> PlanInsights {
    let plan = input.wire();
    if let Some(note) = native_statistics_note(input, &query.text, policies) {
        return PlanInsights { scan_context: Some(true), items: Vec::new(), note: Some(note) };
    }
    let mut items = catalog_insights_with_policies(snapshot, query, input, engine, policies);
    if let Some(rewrite) = crate::analysis::queries::late_filter_rewrite_in(snapshot, query, input, engine) {
        items.push(rewrite);
    }
    let history = crate::analysis::query_is_history(snapshot, query);
    let material = index_work_is_material(snapshot, &[query]);
    let downgrade_rules = policies.plan_for_policy(input.policy()).advice_downgrade_rules;
    culprit_checks::plan_advice::compose_plan_insights(
        input.portable(),
        plan,
        items,
        history,
        material,
        downgrade_rules,
    )
}

/// Catalog safety is also used during detection, before the pipeline decides whether a finding is history.
fn catalog_insights_with_policies(
    snapshot: &Snapshot,
    query: &QueryStat,
    input: PlanInput<'_>,
    engine: Option<EngineAccess>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Vec<PlanInsight> {
    if native_statistics_note(input, &query.text, policies).is_some() {
        return Vec::new();
    }
    let mut found =
        crate::analysis::plan_presentation::insights_in(input).map_or_else(|_| Vec::new(), |insights| insights.items);
    for insight in &mut found {
        qualify_catalog_insight(snapshot, query, input, engine, policies, insight);
    }
    found
}

/// Keep the working step and lookup evidence from the same admitted plan pass.
pub(crate) fn working_lookup(
    snapshot: &Snapshot,
    query: &QueryStat,
    input: PlanInput<'_>,
    engine: EngineAccess,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Option<PlanInsight> {
    engine.require_owner(input.policy().id).ok()?;
    let policy = policies.plan_for_engine(engine.resolved());
    if !policy.insight_rules.iter().any(|rule| rule.role == InsightRole::KeyLookup)
        || native_statistics_note(input, &query.text, policies).is_some()
    {
        return None;
    }
    let working = culprit_plans::insights::working_step_in(input.portable())?;
    let mut lookup = crate::analysis::plan_presentation::insights_in(input).ok()?.items.into_iter().find(|item| {
        policy.insight(&item.rule).is_some_and(|rule| rule.role == InsightRole::KeyLookup)
            && item.nodes.contains(&working.id)
    })?;
    qualify_catalog_insight(snapshot, query, input, Some(engine), policies, &mut lookup);
    Some(lookup)
}

pub(crate) fn catalog_insights_with_shares_in(
    snapshot: &Snapshot,
    query: &QueryStat,
    view: crate::engines::PlanView<'_>,
    engine: Option<EngineAccess>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Vec<(PlanInsight, Option<f64>)> {
    if native_statistics_note(PlanInput::from_view(view), &query.text, policies).is_some() {
        return Vec::new();
    }
    let mut found = crate::analysis::plan_presentation::insight_set_in(view)
        .map_or_else(|_| Vec::new(), |insights| insights.into_items_with_shares());
    for (insight, _) in &mut found {
        qualify_catalog_insight(snapshot, query, PlanInput::from_view(view), engine, policies, insight);
    }
    found
}

fn qualify_catalog_insight(
    snapshot: &Snapshot,
    query: &QueryStat,
    input: PlanInput<'_>,
    engine: Option<EngineAccess>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
    i: &mut PlanInsight,
) {
    let plan = input.wire();
    if i.area == culprit_plans::insights::InsightArea::Index {
        i.scan_context = Some(true);
    }
    if i.area == culprit_plans::insights::InsightArea::Index
        && engine.is_some_and(|access| crate::analysis::evidence::index_catalog_in(snapshot, access).is_some())
    {
        i.severity = Severity::Low;
        i.fix_sql = None;
        i.fix = message!("view.plan_advice.index.definitions_unavailable").into();
        return;
    }
    let Some(rule) = policies.plan_for_policy(input.policy()).insight(&i.rule) else { return };
    let request = match rule.role {
        InsightRole::KeyLookup => {
            lookup_advice(snapshot, query, plan, i, engine, input.policy());
            return;
        }
        InsightRole::Cause(FindingCause::IndexRequest) => i.index_hint.as_ref().and_then(|hint| {
            let (schema, table) = relation_target_in(&snapshot.server.database, hint.target.as_ref()?)?;
            let columns =
                |items: &[culprit_model::SqlIdent]| items.iter().map(|column| column.as_str().to_owned()).collect();
            Some((schema, table, columns(&hint.equality), columns(&hint.inequality), columns(&hint.include)))
        }),
        InsightRole::Covered if i.rule == culprit_model::PortablePlanRule::ScanFilter.id() => {
            i.nodes.first().and_then(|id| plan.nodes().into_iter().find(|n| n.id == *id)).and_then(|n| {
                let (s, t) = plan_target_in(&snapshot.server.database, input.policy().plan, n)?;
                let combined = culprit_checks::plan_advice::scan_filter_predicate(n)?;
                let cols = predicate_columns(&combined);
                Some((s, t, cols.equality, cols.range.into_iter().take(1).collect(), Vec::new()))
            })
        }
        _ => return,
    };
    let Some((schema, table, equality, inequality, mut include)) = request else {
        i.fix_sql = None;
        i.fix = message!("view.plan_advice.index.predicate_unknown").into();
        return;
    };
    let note = match engine {
        Some(access) => {
            crate::analysis::indexes::drop_large_includes_in(snapshot, access.id(), &schema, &table, &mut include)
        }
        None => drop_large_includes(snapshot, &schema, &table, &mut include),
    };
    let wide = include.len() > MAX_INCLUDE;
    if wide {
        include.clear();
    }
    let shape =
        IndexShape { schema: &schema, table: &table, equality: &equality, inequality: &inequality, include: &include };
    if shape.equality.is_empty() && shape.inequality.is_empty() {
        i.fix_sql = None;
        i.fix = message!("view.plan_advice.index.no_keys").into();
        return;
    }
    if catalog::table_gone(snapshot, &table, snapshot.workload.as_ref(), &[query]) {
        i.severity = Severity::Low;
        i.fix_sql = None;
        i.fix = message!("view.plan_advice.index.table_gone").into();
        return;
    }
    let Some(access) = engine else { return };
    let fixed = catalog::fix(snapshot, shape, snapshot.workload.as_ref(), &[query], access);
    if fixed.fix.sql.is_none() && fixed.widens.is_some() {
        i.severity = Severity::Low;
        let object = format!("{schema}.{table}");
        i.title = if i.rule == culprit_model::PortablePlanRule::ScanFilter.id() {
            t!("view.plan_advice.index.matched_scan", table = object)
        } else {
            t!("view.plan_advice.index.matched_request", table = object)
        };
    }
    // A recommendation qualified by this scan's catalog is display-only. Retained
    // synthesis requires the portable plan's original, independently bound recipe.
    let mut fix = vec![fixed.fix.summary];
    i.fix_sql = fixed.fix.sql.as_ref().and_then(culprit_model::SuggestedSql::as_advice).cloned();
    fix.extend(note);
    if wide {
        fix.push(t!("view.plan_advice.index.wide_include"));
    }
    i.fix = ReportText::display_only(fix.join(" "));
    i.verify = message!("view.plan_advice.index.verify").into();
}

fn lookup_advice(
    snapshot: &Snapshot,
    query: &QueryStat,
    plan: &Plan,
    i: &mut PlanInsight,
    engine: Option<EngineAccess>,
    policy: culprit_model::PlanPolicy,
) {
    let nodes = plan.nodes();
    let Some(lookup) = i.nodes.first().and_then(|id| nodes.iter().find(|n| n.id == *id)) else { return };
    let Some((schema, table)) = plan_target_in(&snapshot.server.database, policy.plan, lookup) else { return };
    let catalog: Vec<_> = snapshot
        .columns
        .iter()
        .filter(|column| column.schema.eq_ignore_ascii_case(&schema) && column.table.eq_ignore_ascii_case(&table))
        .map(|column| column.name.as_str())
        .collect();
    let (mut include, unknown) = culprit_checks::plan_advice::lookup_output_columns(
        policy.grammar(),
        &catalog,
        lookup.facts().output_columns.as_deref().unwrap_or_default(),
        crate::engines::native_spec_for_id(policy.id).synthetic_plan_column_prefixes(),
    );
    let note = match engine {
        Some(access) => {
            crate::analysis::indexes::drop_large_includes_in(snapshot, access.id(), &schema, &table, &mut include)
        }
        None => drop_large_includes(snapshot, &schema, &table, &mut include),
    };
    let wide = include.len() > MAX_INCLUDE;
    // A lookup can be appropriate for large payloads; never recommend copying the entire row blindly.
    let mut fix = vec![t!("view.plan_advice.lookup.fix")];
    i.fix_sql = None;
    fix.extend(note);
    if wide {
        fix.push(t!("view.plan_advice.lookup.wide"));
    }
    if unknown {
        fix.push(t!("view.plan_advice.lookup.unknown_columns"));
    }
    if !unknown
        && !wide
        && !include.is_empty()
        && index_work_is_material(snapshot, &[query])
        && let Some(access) = engine
    {
        let index = i
            .nodes
            .iter()
            .skip(1)
            .filter_map(|id| nodes.iter().find(|n| n.id == *id))
            .filter_map(|n| n.names.index.as_ref().map(culprit_model::SqlIdent::as_str))
            .find_map(|name| {
                snapshot.indexes.iter().find(|ix| {
                    ix.schema.eq_ignore_ascii_case(&schema)
                        && ix.table.eq_ignore_ascii_case(&table)
                        && ix.name.eq_ignore_ascii_case(name)
                        && fits_index_filter(access.grammar(), ix, query)
                })
            });
        if let Some(index) = index
            && let Widening::Applicable(widened) =
                crate::analysis::indexes::widen_index_in(snapshot, access, index, &include)
        {
            fix.push(widened.summary);
            i.fix_sql = widened.sql.as_ref().and_then(culprit_model::SuggestedSql::as_advice).cloned();
        }
    }
    i.fix = ReportText::display_only(fix.join(" "));
    i.verify = message!("view.plan_advice.lookup.verify").into();
}

#[cfg(test)]
mod tests {
    use super::{PlanInsights, Severity, Snapshot, lookup_advice};
    use culprit_model::EngineId;
    use culprit_model::plan::{NodeKind, PlanIndexHint};

    fn workload(engine: EngineId, hours: f64, mean: f64) -> Snapshot {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        s.server.engine = engine.clone();
        s.indexes.clear();
        s.missing_indexes.clear();
        let w = s.workload.as_mut().unwrap();
        let mut q = w.queries.iter().find(|q| q.id == "9").unwrap().clone();
        q.first_seen = None;
        q.last_seen = None;
        q.trend = None;
        q.executions = 100.0;
        q.mean_time_ms = mean;
        q.total_time_ms = mean * q.executions;
        q.text = "SELECT id FROM shop.orders WHERE status = 1".into();
        let p = q.plan.as_mut().unwrap();
        *p = crate::analysis::plan_fixture::for_owner(p, engine);
        crate::analysis::plan_fixture::edit(p, |fixture| {
            fixture.statement = Some(q.text.clone());
            fixture.warnings.clear();
            fixture.total_cost = 100_000.0;
            let n = &mut fixture.root;
            n.op = "Table Scan".into();
            n.kind = NodeKind::Scan;
            n.object = Some("shop.orders".into());
            n.index = None;
            n.predicate = Some("status = 1".into());
            n.seek_predicate = None;
            n.est_rows = 100.0;
            n.est_executions = 1.0;
            n.table_rows = Some(1_000_000.0);
            n.rows_read = Some(1_000_000.0);
            n.act_rows = None;
            n.act_executions = None;
            n.act_time_ms = None;
            n.self_cost = fixture.total_cost;
            n.subtree_cost = fixture.total_cost;
            n.children.clear();
            n.props.clear();
            n.warnings.clear();
            *n.facts_mut() = Default::default();
        });
        w.windowed = true;
        w.window_hours = Some(hours);
        w.hourly_time_ms = None;
        w.total_time_ms = q.total_time_ms;
        w.total_executions = q.executions;
        w.queries = vec![q];
        s
    }

    #[test]
    fn cheap_plans_keep_the_scaling_concern_without_current_incident_urgency() {
        for engine in [
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
        ] {
            for hours in [1.0, 24.0, 168.0, 720.0] {
                let s = workload(engine.clone(), hours, 0.1);
                let q = &s.queries()[0];
                let p = q.plan.as_ref().unwrap();
                assert!(
                    !{
                        let plan: &culprit_portable_roster::BuiltinPlan = p;
                        let roster =
                            culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
                        let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
                        crate::analysis::plan_presentation::insights_in(
                            crate::analysis::plan_presentation::PlanInput::from_view(view),
                        )
                        .unwrap()
                        .items
                    }
                    .is_empty(),
                    "{engine:?}"
                );
                let reading = {
                    let snapshot: &crate::SnapshotDraft = &s;
                    let plan: &culprit_portable_roster::BuiltinPlan = p;
                    assert_eq!(snapshot.server.engine, plan.engine);
                    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
                    let owner = roster.require(&snapshot.server.engine).unwrap();
                    let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
                    crate::analysis::query_plan_insights_in(
                        snapshot,
                        q,
                        crate::analysis::plan_presentation::PlanInput::from_view(view),
                        Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
                    )
                };
                assert!(!reading.items.is_empty(), "a structural warning must remain visible");
                assert!(reading.items.iter().all(|i| i.severity == Severity::Low && i.fix_sql.is_none()));
                assert!(reading.note.as_deref().unwrap().contains("table size or call volume grows"));
                assert!(reading.items.iter().any(|i| i.detail.contains("status")), "retain the mechanism");
            }
        }
    }

    #[test]
    fn current_cost_can_justify_advice_and_once_only_work_remains_history() {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let read = |s: &Snapshot| {
            let q = &s.queries()[0];
            {
                let snapshot: &crate::SnapshotDraft = s;
                let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
                assert_eq!(snapshot.server.engine, plan.engine);
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
                crate::analysis::query_plan_insights_in(
                    snapshot,
                    q,
                    crate::analysis::plan_presentation::PlanInput::from_view(view),
                    Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
                )
            }
        };
        assert!(read(&s).items.iter().any(|i| i.severity > Severity::Low && i.fix_sql.is_some()));
        let q = &mut s.workload.as_mut().unwrap().queries[0];
        q.executions = 1.0;
        assert!(read(&s).items.iter().all(|i| i.severity == Severity::Low && i.fix_sql.is_none()));
        assert!(read(&s).note.unwrap().contains("ran once or stopped"));
    }

    #[test]
    fn a_small_table_scan_keeps_growth_guidance_before_it_becomes_expensive() {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 0.1);
        crate::analysis::plan_fixture::edit(
            s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap(),
            |fixture| {
                let n = &mut fixture.root;
                n.table_rows = Some(200.0);
                n.rows_read = Some(200.0);
                n.est_rows = 1.0;
            },
        );
        let q = &s.queries()[0];
        let reading = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        };
        assert!(
            reading
                .note
                .as_deref()
                .unwrap()
                .contains("low current cost does not establish that the access path will scale")
        );
        assert!(reading.items.iter().all(|i| i.fix_sql.is_none()));
        let q = &mut s.workload.as_mut().unwrap().queries[0];
        q.mean_time_ms = 500.0;
        q.total_time_ms = q.mean_time_ms * q.executions;
        crate::analysis::plan_fixture::edit(q.plan.as_mut().unwrap(), |fixture| {
            let n = &mut fixture.root;
            n.table_rows = Some(1_000_000.0);
            n.rows_read = Some(1_000_000.0);
        });
        let q = &s.queries()[0];
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &s;
                let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
                assert_eq!(snapshot.server.engine, plan.engine);
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
                crate::analysis::query_plan_insights_in(
                    snapshot,
                    q,
                    crate::analysis::plan_presentation::PlanInput::from_view(view),
                    Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
                )
            }
            .items
            .iter()
            .any(|i| i.severity > Severity::Low)
        );
    }

    #[test]
    fn current_index_coverage_and_large_payloads_override_an_old_hint() {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let fixture: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut index = fixture.indexes[0].clone();
        index.schema = "shop".into();
        index.table = "orders".into();
        index.name = "ix_orders_status".into();
        index.columns = vec!["status".into()];
        index.include.clear();
        index.filter = None;
        index.is_disabled = false;
        s.indexes.push(index);
        let mut col = s.columns[0].clone();
        col.schema = "shop".into();
        col.table = "orders".into();
        col.name = "payload".into();
        col.data_type = "nvarchar(max)".into();
        s.columns.push(col);
        let p = s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(p, |plan| {
            plan.index_hints.push(PlanIndexHint {
                target: crate::analysis::plan_fixture::relation("shop.orders"),
                equality: vec![culprit_model::SqlIdent::new("status").unwrap()],
                inequality: vec![],
                include: vec![culprit_model::SqlIdent::new("payload").unwrap()],
                impact_pct: 99.0,
            })
        });
        let q = &s.queries()[0];
        let reading = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        };
        let i = reading
            .items
            .iter()
            .find(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MissingIndexHint.id())
            .unwrap();
        assert!(i.fix_sql.is_none());
        assert_eq!(i.severity, Severity::Low);
        assert!(i.fix.contains("ix_orders_status") && i.fix.contains("payload"), "{}", i.fix);
        s.indexes[0].filter = Some("is_deleted = 0".into());
        let q = &s.queries()[0];
        let reading = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        };
        let i = reading
            .items
            .iter()
            .find(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MissingIndexHint.id())
            .unwrap();
        assert!(
            crate::test_support::granted_advice(crate::analysis::test_engine_access(&s).profile(), i.fix_sql.as_ref())
                .as_deref()
                .unwrap()
                .contains("CREATE"),
            "unproven filtered coverage cannot suppress advice"
        );
        assert!(
            !crate::test_support::granted_advice(crate::analysis::test_engine_access(&s).profile(), i.fix_sql.as_ref())
                .as_deref()
                .unwrap()
                .contains("payload")
        );
    }

    #[test]
    fn multiple_requests_for_one_operator_keep_the_selected_requests_keys() {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let p = s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        for (key, impact_pct) in [("customer_id", 55.0), ("status", 95.0)] {
            crate::analysis::plan_fixture::edit(p, |plan| {
                plan.index_hints.push(PlanIndexHint {
                    target: crate::analysis::plan_fixture::relation("shop.orders"),
                    equality: vec![culprit_model::SqlIdent::new(key).unwrap()],
                    inequality: vec![],
                    include: vec![],
                    impact_pct,
                })
            });
        }
        let q = &s.queries()[0];
        let found = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        };
        let hints: Vec<_> = found
            .items
            .iter()
            .filter(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MissingIndexHint.id())
            .collect();
        // Core keeps the strongest request per operator. Its identity must survive that choice, rather than
        // retrieving the first request that happens to name the same table.
        assert_eq!(hints.len(), 1);
        assert_eq!(
            hints[0].index_hint.as_ref().unwrap().equality.iter().map(|name| name.as_str()).collect::<Vec<_>>(),
            vec!["status"]
        );
        for i in hints {
            let key = &i.index_hint.as_ref().unwrap().equality[0];
            assert!(
                crate::test_support::granted_advice(
                    crate::analysis::test_engine_access(&s).profile(),
                    i.fix_sql.as_ref()
                )
                .as_deref()
                .unwrap()
                .contains(&format!("([{key}])")),
                "{i:?}"
            );
        }
    }

    #[test]
    fn redaction_preserves_workload_priority_and_withheld_index_sql() {
        let s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 0.1);
        let q = &s.queries()[0];
        let mut p = q.plan.clone().unwrap();
        let insights = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = &p;
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        };
        crate::analysis::plan_fixture::edit(&mut p, |plan| plan.insights = Some(insights));
        let redacted = {
            let plan: &culprit_portable_roster::BuiltinPlan = &p;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::plan_presentation::redact_plan_in(view).unwrap()
        };
        let reading = redacted.insights.as_ref().unwrap();
        assert!(!reading.items.is_empty());
        assert!(reading.items.iter().all(|i| i.severity == Severity::Low && i.fix_sql.is_none()));
        assert!(reading.note.as_deref().unwrap().contains("scaling risks"));
    }

    #[test]
    fn a_failed_index_source_is_unknown_not_evidence_that_no_index_exists() {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        s.server.capabilities.retain(|c| *c != culprit_model::Capability::IndexUsage);
        s.sources.retain(|o| o.source != "indexes");
        s.sources.push(culprit_model::coverage::SourceOutcome {
            source: culprit_model::SourceId::parse("indexes").expect("a valid source identifier"),
            state: culprit_model::coverage::SourceState::Unavailable,
            reason: Some(culprit_model::LocalizedText::raw("Index definitions unavailable")),
        });
        let q = &s.queries()[0];
        let found = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        };
        assert!(!found.items.is_empty());
        assert!(found.items.iter().all(|i| i.severity == Severity::Low && i.fix_sql.is_none()));
        assert!(found.items.iter().any(|i| i.fix.contains("definitions were unavailable")));
    }

    #[test]
    fn advisor_catalog_rows_are_distinct_from_captured_cardinality() {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let t = s.tables.iter_mut().find(|t| t.schema == "shop" && t.name == "orders").unwrap();
        t.rows = Some(2_000_000.0);
        let report = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let advice = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let c = advice.candidates.iter().find(|c| c.table == "orders").unwrap();
        assert_eq!(c.table_rows, Some(2_000_000.0));
        assert!(c.reason.contains("1.0M") && c.reason.contains("2.0M"), "{}", c.reason);
        assert!(!c.verify.iter().any(|v| v.contains("becomes a seek") || v.contains("share of database time drops")));
    }

    fn prepared_lookup(snapshot: &Snapshot) -> (super::Plan, culprit_plans::insights::PlanInsight) {
        let mut plan = snapshot.queries()[0].plan.clone().unwrap();
        let mut insight = read(snapshot).items.remove(0);
        let mut seek = plan.root.clone();
        seek.id = 401;
        seek.index = Some(snapshot.indexes[0].name.clone());
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.children.push(seek);
            plan.root.id = 400;
            plan.root.kind = NodeKind::Lookup;
            plan.root.op = "Key Lookup".into();
            plan.root.facts_mut().output_columns = Some(vec!["customer_id".into()]);
        });
        insight.nodes = vec![400, 401];
        (plan, insight)
    }

    fn lookup_sql(snapshot: &Snapshot, plan: &super::Plan, mut insight: culprit_plans::insights::PlanInsight) -> bool {
        let access = crate::analysis::test_engine_access(snapshot);
        lookup_advice(
            snapshot,
            &snapshot.queries()[0],
            plan,
            &mut insight,
            Some(access),
            access.resolved().plan_policy(),
        );
        insight.fix_sql.is_some()
    }

    #[test]
    fn only_a_seek_on_the_same_typed_relation_can_authorize_covering_sql() {
        let snapshot = indexed_with_payload();
        let (original, insight) = prepared_lookup(&snapshot);
        assert!(lookup_sql(&snapshot, &original, insight.clone()));
        for target in ["archive.orders", "shop.other", "other_db.shop.orders", ""] {
            let mut plan = original.clone();
            crate::analysis::plan_fixture::edit(&mut plan, |plan| {
                plan.root.children[0].names.relation = crate::analysis::plan_fixture::relation(target);
            });
            assert!(!lookup_sql(&snapshot, &plan, insight.clone()), "{target}");
        }
        let mut alias = original;
        crate::analysis::plan_fixture::edit(&mut alias, |plan| {
            plan.root.children[0].names.alias = Some(culprit_model::SqlIdent::new("other_reference").unwrap());
        });
        assert!(!lookup_sql(&snapshot, &alias, insight));
    }

    #[test]
    fn ambiguous_lookup_index_definitions_never_authorize_covering_sql_in_either_order() {
        let mut snapshot = indexed_with_payload();
        let (plan, insight) = prepared_lookup(&snapshot);
        assert!(lookup_sql(&snapshot, &plan, insight.clone()));
        let mut conflicting = snapshot.indexes[0].clone();
        conflicting.columns = vec!["another_key".into()];
        snapshot.indexes.push(conflicting);
        assert!(!lookup_sql(&snapshot, &plan, insight.clone()));
        snapshot.indexes.reverse();
        assert!(!lookup_sql(&snapshot, &plan, insight));
    }

    #[test]
    fn lookup_projection_uses_typed_columns_never_the_display_list() {
        let original: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let mut index = original.indexes.iter().find(|i| i.table == "orders" && !i.is_clustered).unwrap().clone();
        index.columns = vec!["status".into()];
        index.include.clear();
        index.filter = None;
        s.indexes.push(index.clone());
        let mut dotted = s.columns.iter().find(|c| c.table == "orders" && c.name == "customer_id").unwrap().clone();
        dotted.name = "name.with.dot".into();
        s.columns.push(dotted);
        let q = &s.queries()[0];
        let mut plan = q.plan.clone().unwrap();
        let mut insight = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = &plan;
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        }
        .items[0]
            .clone();
        let mut seek = plan.root.clone();
        seek.id = 401;
        seek.index = Some(index.base.name);
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.children.push(seek);
            plan.root.id = 400;
            plan.root.kind = NodeKind::Lookup;
            plan.root.op = "Key Lookup".into();
        });
        insight.nodes = vec![400, 401];
        for (output, display, expected) in [
            (vec!["customer_id".into()], "stale_not_a_column", Some("[customer_id]")),
            (vec!["name.with.dot".into()], "stale_not_a_column", Some("[name.with.dot]")),
            (vec!["[name.with.dot]".into()], "stale_not_a_column", Some("[name.with.dot]")),
            (Vec::new(), "customer_id", None),
        ] {
            crate::analysis::plan_fixture::edit(&mut plan, |plan| {
                plan.root.facts_mut().output_columns = Some(output);
                plan.root.props.insert("OutputList".into(), display.into());
            });
            let mut finding = insight.clone();
            let access = crate::analysis::test_engine_access(&s);
            lookup_advice(&s, q, &plan, &mut finding, Some(access), access.resolved().plan_policy());
            match expected {
                Some(column) => {
                    assert!(
                        crate::test_support::granted_advice(
                            crate::analysis::test_engine_access(&s).profile(),
                            finding.fix_sql.as_ref()
                        )
                        .as_deref()
                        .is_some_and(|sql| sql.contains(column)),
                        "{finding:?}"
                    )
                }
                None => assert!(finding.fix_sql.is_none()),
            }
        }
    }

    /// Everything a plan reading says in words, one line a part.
    fn said(r: &PlanInsights) -> String {
        let mut out = Vec::new();
        for i in &r.items {
            out.push(format!("{} · {:?}", i.rule, i.severity));
            out.push(format!("title: {}", i.title));
            out.push(format!("fix: {}", i.fix));
            out.push(format!("verify: {}", i.verify));
        }
        if let Some(note) = &r.note {
            out.push(format!("note: {note}"));
        }
        out.join("\n")
    }

    #[track_caller]
    fn same(actual: &str, expected: &str) {
        assert!(actual == expected, "said:\n{actual}\n\nwhere the English was:\n{expected}");
    }

    fn read(s: &Snapshot) -> PlanInsights {
        let q = &s.queries()[0];
        {
            let snapshot: &crate::SnapshotDraft = s;
            let plan: &culprit_portable_roster::BuiltinPlan = q.plan.as_ref().unwrap();
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        }
    }

    fn hint(s: &mut Snapshot, table: &str, equality: &[&str], include: &[&str]) {
        let p = s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(p, |plan| {
            plan.index_hints.push(PlanIndexHint {
                target: crate::analysis::plan_fixture::relation(table),
                equality: equality.iter().map(|c| culprit_model::SqlIdent::new(*c).unwrap()).collect(),
                inequality: vec![],
                include: include.iter().map(|c| culprit_model::SqlIdent::new(*c).unwrap()).collect(),
                impact_pct: 90.0,
            })
        });
    }

    fn edit_root(s: &mut Snapshot, edit: impl FnOnce(&mut culprit_model::plan::PlanNode)) {
        let plan = s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| edit(&mut plan.root));
    }

    /// `shop.orders` with an index on `status` and a `payload` column too large to copy into one.
    fn indexed_with_payload() -> Snapshot {
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let fixture: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut index = fixture.indexes.iter().find(|i| i.table == "orders" && !i.is_clustered).unwrap().clone();
        index.name = "ix_orders_status".into();
        index.columns = vec!["status".into()];
        index.include.clear();
        index.filter = None;
        index.is_disabled = false;
        s.indexes.push(index);
        let mut col = s.columns.iter().find(|c| c.table == "orders").unwrap().clone();
        col.name = "payload".into();
        col.data_type = "nvarchar(max)".into();
        s.columns.push(col);
        s
    }

    // What a plan reading says of a cheap statement, one that ran once, and a scan of a small table, word for word.
    #[test]
    fn plan_readings_say_what_the_workload_establishes_in_english() {
        let mut out = vec![said(&read(&workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 0.1)))];
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        s.workload.as_mut().unwrap().queries[0].executions = 1.0;
        out.push(said(&read(&s)));
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 0.1);
        edit_root(&mut s, |n| {
            (n.table_rows, n.rows_read, n.est_rows) = (Some(200.0), Some(200.0), 1.0);
        });
        out.push(said(&read(&s)));
        same(
            &out.join("\n--\n"),
            r#"scan-filter · Low
title: Reads 1.0M rows of shop.orders to keep 100
fix: The selected workload does not establish material execution cost. Structural concerns remain relevant as table size or call volume grows; compare reads and time under representative load before changing an index. Create an index on status.
verify: Obtain a newly compiled plan and compare reads and execution time with equivalent parameters and load. Check index usage and write cost; a retained scan or old stored suggestion alone does not establish success or failure.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan. The selected workload does not establish material execution cost. Structural concerns remain relevant as table size or call volume grows; compare reads and time under representative load before changing an index.
--
scan-filter · Low
title: Reads 1.0M rows of shop.orders to keep 100
fix: This statement ran once or stopped running in the selected workload. These are observations about its captured plan, not a current incident. Recheck if the workload returns. Create an index on status.
verify: Obtain a newly compiled plan and compare reads and execution time with equivalent parameters and load. Check index usage and write cost; a retained scan or old stored suggestion alone does not establish success or failure.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan. This statement ran once or stopped running in the selected workload. These are observations about its captured plan, not a current incident. Recheck if the workload returns.
--
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan. A filtered scan of a small table can be appropriate today. Track rows read and execution time as the table grows; low current cost does not establish that the access path will scale."#,
        );
    }

    #[test]
    fn portable_scans_use_existing_catalog_keys_without_optimizer_requests() {
        let existing = indexed_with_payload().indexes.pop().unwrap();
        for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::MYSQL] {
            let mut snapshot = workload(engine.clone(), 24.0, 500.0);
            let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
            crate::analysis::plan_fixture::edit(plan, |plan| plan.index_hints.clear());
            snapshot.indexes.push(existing.clone());
            assert!(snapshot.missing_indexes.is_empty());

            let reading = read(&snapshot);
            let scan = reading
                .items
                .iter()
                .find(|item| item.rule == culprit_model::PortablePlanRule::ScanFilter.id())
                .unwrap_or_else(|| panic!("expected a scan insight for {engine:?}"));
            assert_eq!(scan.title, culprit_model::t!("view.plan_advice.index.matched_scan", table = "shop.orders"));
            assert_eq!(scan.severity, Severity::Low);
            assert!(scan.fix_sql.is_none());
        }
    }

    // What index advice from a plan says where the catalog can't back keys, word for word.
    #[test]
    fn plan_index_advice_says_what_the_catalog_allows_in_english() {
        let mut out = Vec::new();
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        s.server.capabilities.retain(|c| *c != culprit_model::Capability::IndexUsage);
        s.sources.retain(|o| o.source != "indexes");
        s.sources.push(culprit_model::coverage::SourceOutcome {
            source: culprit_model::SourceId::parse("indexes").expect("a valid source identifier"),
            state: culprit_model::coverage::SourceState::Unavailable,
            reason: Some(culprit_model::LocalizedText::raw("Index definitions unavailable")),
        });
        out.push(said(&read(&s)));
        // MySQL's filter above the scan: the scan itself carries no predicate to take keys from.
        let mut s = workload(culprit_portable_roster::engine_ids::MYSQL, 24.0, 500.0);
        edit_root(&mut s, |n| {
            let mut scan = n.clone();
            (scan.id, scan.predicate) = (2, None);
            (n.op, n.kind, n.object, n.table_rows, n.rows_read) = ("Filter".into(), NodeKind::Other, None, None, None);
            n.children.push(scan);
        });
        out.push(said(&read(&s)));
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        hint(&mut s, "shop.orders", &[], &[]);
        out.push(said(&read(&s)));
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        s.workload.as_mut().unwrap().queries[0].executions = 1.0;
        hint(&mut s, "shop.gone_table", &["status"], &[]);
        out.push(said(&read(&s)));
        let mut s = indexed_with_payload();
        hint(&mut s, "shop.orders", &["status"], &["payload"]);
        out.push(said(&read(&s)));
        out.push(said(&read(&indexed_with_payload())));
        let mut s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        hint(&mut s, "shop.orders", &["customer_id"], &["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"]);
        out.push(said(&read(&s)));
        same(
            &out.join("\n--\n"),
            r#"scan-filter · Low
title: Reads 1.0M rows of shop.orders to keep 100
fix: Current index definitions were unavailable in this scan. Inspect the current keys, filters and included columns before choosing an index change; the captured structure can still pose a scaling risk.
verify: Explain again: orders reads about as many rows as it keeps.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan.
--
scan-filter · High
title: Reads 1.0M rows of shop.orders to keep 100
fix: Check the complete predicate and current index definitions before choosing index keys.
verify: Explain again: orders reads about as many rows as it keeps.
note: MySQL's EXPLAIN has no actual rows, spills, memory or threads; EXPLAIN ANALYZE adds actual rows.
--
missing-index-hint · High
title: SQL Server estimates an index on shop.orders () would make this 90% cheaper
fix: Inspect the complete predicate and current index definitions; these conditions do not establish a safe choice of index keys.
verify: Explain again: the suggestion is gone and the read of orders becomes a seek.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan.
--
scan-filter · Low
title: Reads 1.0M rows of shop.orders to keep 100
fix: This statement ran once or stopped running in the selected workload. These are observations about its captured plan, not a current incident. Recheck if the workload returns. Create an index on status.
verify: Obtain a newly compiled plan and compare reads and execution time with equivalent parameters and load. Check index usage and write cost; a retained scan or old stored suggestion alone does not establish success or failure.
missing-index-hint · Low
title: SQL Server estimates an index on shop.gone_table (status) would make this 90% cheaper
fix: This statement ran once or stopped running in the selected workload. These are observations about its captured plan, not a current incident. Recheck if the workload returns. The captured table is absent from this scan's catalog. Confirm the current schema before acting on this historical plan.
verify: Explain again: the suggestion is gone and the read of gone_table becomes a seek.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan. This statement ran once or stopped running in the selected workload. These are observations about its captured plan, not a current incident. Recheck if the workload returns.
--
missing-index-hint · Low
title: The captured request on shop.orders has matching index keys now
fix: ix_orders_status already starts with these columns, so the remaining gap is small. Check whether the queries below use it; if not, look at their predicates for type mismatches or functions on the column. Left payload out of INCLUDE: its type can hold large values, and including it would copy whatever it holds into the index. The rows the index finds go back to the table for it.
verify: Obtain a newly compiled plan and compare reads and execution time with equivalent parameters and load. Check index usage and write cost; a retained scan or old stored suggestion alone does not establish success or failure.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan.
--
scan-filter · Low
title: The captured scan on shop.orders has matching index keys now
fix: ix_orders_status already starts with these columns, so the remaining gap is small. Check whether the queries below use it; if not, look at their predicates for type mismatches or functions on the column.
verify: Obtain a newly compiled plan and compare reads and execution time with equivalent parameters and load. Check index usage and write cost; a retained scan or old stored suggestion alone does not establish success or failure.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan.
--
missing-index-hint · High
title: SQL Server estimates an index on shop.orders (customer_id) would make this 90% cheaper
fix: Create an index on customer_id. The wide INCLUDE list is omitted. Select fewer columns and test a narrow index before copying the payload into an index.
verify: Obtain a newly compiled plan and compare reads and execution time with equivalent parameters and load. Check index usage and write cost; a retained scan or old stored suggestion alone does not establish success or failure.
note: Estimated plan: misestimates, spills, unused memory grants and uneven threads need an actual plan."#,
        );
    }

    // What a lookup's advice says of covering it, word for word: a narrow projection, an unknown column, a wide one,
    // and a column too large to copy.
    #[test]
    fn lookup_advice_says_what_covering_costs_in_english() {
        let mut s = indexed_with_payload();
        s.indexes.last_mut().unwrap().name = "ix_orders_status".into();
        let q = &s.queries()[0];
        let mut plan = q.plan.clone().unwrap();
        let mut insight = {
            let snapshot: &crate::SnapshotDraft = &s;
            let plan: &culprit_portable_roster::BuiltinPlan = &plan;
            assert_eq!(snapshot.server.engine, plan.engine);
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
            crate::analysis::query_plan_insights_in(
                snapshot,
                q,
                crate::analysis::plan_presentation::PlanInput::from_view(view),
                Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
            )
        }
        .items[0]
            .clone();
        let mut seek = plan.root.clone();
        seek.id = 401;
        seek.index = Some("ix_orders_status".into());
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.children.push(seek);
            plan.root.id = 400;
            plan.root.kind = NodeKind::Lookup;
            plan.root.op = "Key Lookup".into();
        });
        insight.nodes = vec![400, 401];
        let mut out = Vec::new();
        for output in [
            vec!["customer_id"],
            vec!["stale_not_a_column"],
            vec!["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"],
            vec!["payload", "customer_id"],
        ] {
            crate::analysis::plan_fixture::edit(&mut plan, |plan| {
                plan.root.facts_mut().output_columns = Some(output.iter().map(|c| c.to_string()).collect())
            });
            let mut finding = insight.clone();
            let access = crate::analysis::test_engine_access(&s);
            lookup_advice(&s, q, &plan, &mut finding, Some(access), access.resolved().plan_policy());
            out.push(format!("fix: {}\nverify: {}", finding.fix, finding.verify));
        }
        same(
            &out.join("\n--\n"),
            r#"fix: Select fewer columns where possible. Test adding only the narrow columns needed by frequent reads as included columns, balancing saved lookups against index size and write cost. ix_orders_status already has the right keys but makes every matching row go back to the table for customer_id. Rebuild it with those columns included so it covers the query. The statement keeps its keys, their order, its filter and the columns it already includes; restate DATA_COMPRESSION, FILLFACTOR or its partition scheme in it if the index uses them.
verify: Compare a newly compiled plan, lookup counts, reads and time under equivalent parameters and load. Retain a covering index only if its read benefit justifies its storage and write cost.
--
fix: Select fewer columns where possible. Test adding only the narrow columns needed by frequent reads as included columns, balancing saved lookups against index size and write cost. Confirm the projection against current column definitions before choosing INCLUDE columns.
verify: Compare a newly compiled plan, lookup counts, reads and time under equivalent parameters and load. Retain a covering index only if its read benefit justifies its storage and write cost.
--
fix: Select fewer columns where possible. Test adding only the narrow columns needed by frequent reads as included columns, balancing saved lookups against index size and write cost. The remaining projection is also wide; a covering index is not automatically worthwhile. Confirm the projection against current column definitions before choosing INCLUDE columns.
verify: Compare a newly compiled plan, lookup counts, reads and time under equivalent parameters and load. Retain a covering index only if its read benefit justifies its storage and write cost.
--
fix: Select fewer columns where possible. Test adding only the narrow columns needed by frequent reads as included columns, balancing saved lookups against index size and write cost. Left payload out of INCLUDE: its type can hold large values, and including it would copy whatever it holds into the index. The rows the index finds go back to the table for it. ix_orders_status already has the right keys but makes every matching row go back to the table for customer_id. Rebuild it with those columns included so it covers the query. The statement keeps its keys, their order, its filter and the columns it already includes; restate DATA_COMPRESSION, FILLFACTOR or its partition scheme in it if the index uses them.
verify: Compare a newly compiled plan, lookup counts, reads and time under equivalent parameters and load. Retain a covering index only if its read benefit justifies its storage and write cost."#,
        );
    }

    // An actual plan with untimed steps says their share isn't measured, word for word.
    #[test]
    fn untimed_steps_are_said_to_have_no_measured_share() {
        let s = workload(culprit_portable_roster::engine_ids::MSSQL, 24.0, 500.0);
        let mut plan = s.queries()[0].plan.clone().unwrap();
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.kind = culprit_model::plan::PlanKind::Actual;
            plan.root.act_time_ms = Some(10.0);
        });
        let mut leaf = plan.root.clone();
        leaf.children.clear();
        for (id, time) in [(2, Some(5.0)), (3, None)] {
            let mut child = leaf.clone();
            (child.id, child.act_time_ms) = (id, time);
            crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.root.children.push(child));
        }
        same(
            {
                let plan: &culprit_portable_roster::BuiltinPlan = &plan;
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
                let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
                crate::analysis::plan_presentation::plan_view_resolved(view).unwrap()
            }
            .time_note
            .as_deref()
            .unwrap_or("-"),
            r#"Only recorded operator times contribute; untimed steps have no measured share."#,
        );
    }
}
