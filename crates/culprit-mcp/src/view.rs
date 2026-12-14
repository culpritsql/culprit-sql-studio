//! Compact, agent-shaped JSON for reports, plans, sessions and result sets. Long database text is clipped so a single
//! tool result never floods the agent's context.

use std::collections::BTreeMap;

use culprit_core::{BlockNode, Changes, Finding, LiveState, QueryStat, Report, Workload};
use culprit_model::events::qualified_subject;
use culprit_model::{
    SensitiveKind,
    disclosure::{SqlDisclosure, SqlFragment},
};
use culprit_model::{
    Severity,
    error::{Error, Result},
    finding::Category,
    format,
    interactive::ResultSet,
    plan::PlanNode,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::PlanView;
use culprit_protocol::Session;
#[cfg(test)]
use culprit_workspace::AgentAccess;
use culprit_workspace::presentation::{
    catalog::NativeCatalog,
    mask::{IdentityMasker, mask_finding_id},
    statement::bounded_template,
    text::compact_label as clip,
};
use serde_json::{Value, json};

use crate::disclosure::unproven_fix_sql;
use culprit_checks::query_ranking::QueryOrder;
#[cfg(test)]
mod columnstore_tests;
#[cfg(test)]
mod index_usage_tests;
#[cfg(test)]
mod type_schema_tests;

const TEXT_SHORT: usize = 300;
const TEXT_FULL: usize = 8_000;
const CELL: usize = 1_000;

fn round(value: f64, places: i32) -> f64 {
    let factor = 10f64.powi(places);
    (value * factor).round() / factor
}

fn pct(ratio: f64) -> f64 {
    round(ratio * 100.0, 1)
}

fn window(w: &Workload) -> Value {
    json!({
        "source": w.source,
        "hours": w.measurement_hours().map(|hours| round(hours, 1)),
        "cumulative_since_stats_reset": !w.is_windowed(),
        "application_log": w.log,
        "start": w.window_start,
        "end": w.window_end,
    })
}

fn scan_header(
    report: &Report,
    engine: culprit_model::ResolvedEngine,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let s = &report.snapshot;
    json!({
        "connection": s.connection,
        "engine": s.server.engine,
        "environment": s.environment,
        "server": culprit_workspace::presentation::disclosure::sanitized_server_header(
            &s.server.product,
            &s.server.version,
            engine,
            policy,
        ),
        "database": masker.mask_if(policy, SensitiveKind::DatabaseName, &s.server.database),
        "scanned_at": s.taken_at,
        "window": s.workload.as_ref().map(window),
        "headline": policy.opaque(&report.summary.headline),
    })
}

pub fn findings(
    report: &Report,
    engine: culprit_model::ResolvedEngine,
    category: Option<Category>,
    min: Severity,
    limit: usize,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let matching: Vec<&Finding> = culprit_workspace::presentation::findings::select(report, category, min).collect();
    let shown: Vec<Value> = matching
        .iter()
        .take(limit)
        .map(|f| {
            json!({
                "id": mask_finding_id(f, policy, masker),
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "title": policy.opaque(&f.title),
                "impact": policy.opaque(&f.impact.label),
                "db_time_pct": f.impact.db_time_share.map(pct),
                "inactive": f.inactive.then_some(true),
            })
        })
        .collect();
    let locked: Vec<Value> = report
        .locked
        .iter()
        .map(|l| json!({ "check": l.check.title, "needs": l.missing.iter().copied().map(culprit_core::engines::recorded_capability_label).collect::<Vec<_>>() }))
        .collect();
    json!({
        "scan": scan_header(report, engine, policy, masker),
        "total": matching.len(),
        "findings": shown,
        "locked_checks": (!locked.is_empty()).then_some(locked),
    })
}

pub fn lint_sql(
    report: &Report,
    findings: &[Finding],
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let shown: Vec<Value> = findings
        .iter()
        .enumerate()
        .map(|(index, f)| {
            // Never sign caller-supplied SQL identifiers with the workspace masking key.
            let id =
                if policy.allows_original() { f.id.to_string() } else { format!("lint:{}:{}", f.check, index + 1) };
            let fix_sql = unproven_fix_sql(f.fix.as_ref().and_then(|fix| fix.sql.as_ref()), policy)?;
            Ok(json!({
                "id": id,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "title": policy.opaque(&f.title),
                "summary": policy.opaque(&f.summary),
                "impact": policy.opaque(&f.impact.label),
                "fix": f.fix.as_ref().map(|x| json!({
                    "summary": policy.opaque(&x.summary),
                    "sql": fix_sql,
                    "cost": x.cost.as_deref().map(|cost| policy.opaque(cost)),
                })),
                "fix_sql": fix_sql,
                "verify": f.verify.iter().map(|text| policy.opaque(text)).collect::<Vec<_>>(),
            }))
        })
        .collect::<Result<_>>()?;
    Ok(json!({
        "connection": report.snapshot.connection,
        "engine": report.snapshot.server.engine,
        "database": masker.mask_if(policy, culprit_model::SensitiveKind::DatabaseName, &report.snapshot.server.database),
        "total": findings.len(),
        "findings": shown,
    }))
}

pub fn finding_in(
    report: &culprit_core::ResolvedReport<'_>,
    f: &Finding,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let brief = if policy.allows_original() {
        json!(culprit_core::analysis::agent_brief_in(report, f)?)
    } else {
        json!(policy.opaque(&f.summary))
    };
    Ok(json!({
        "id": mask_finding_id(f, policy, masker),
        "title": policy.opaque(&f.title),
        "severity": f.severity,
        "confidence": f.confidence,
        "category": f.category,
        "query_ids": f.queries.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(),
        "fix_sql": unproven_fix_sql(f.fix.as_ref().and_then(|fix| fix.sql.as_ref()), policy)?,
        "brief": brief,
    }))
}

fn query_row(w: &Workload, q: &QueryStat, policy: SqlDisclosure) -> Value {
    // Share, runs a day and average as every surface states them (`Workload::cost_of`): over Culprit's scans where they
    // measured it (`measured_over`), with the source's totals beside them where those differ twofold (`totals`).
    let cost = w.cost_of(q);
    let scans = w.scans_of(q).filter(|_| w.statement_time_per_day(q).is_some());
    json!({
        "id": q.id,
        "db_time_pct": pct(cost.share),
        // Per day only where its runs came that way, over 20 hours or more; null for a burst or a few runs, with the
        // measured runs and their window.
        "runs_per_day": scans.map(|s| s.per_day(s.runs)).or_else(|| w.runs_per_day_of(q)).map(|v| round(v, 1)),
        "runs": round(q.executions, 0),
        // How often it ran in words, as the brief says it: a burst by when it ran ("750 runs on Oct 11, 15:51–15:55
        // UTC"), never a rate a day.
        "how_often": cost.runs,
        "window_hours": w.measurement_hours().map(|hours| round(hours, 2)),
        "measured_over": scans.map(|s| s.phrase()),
        "totals": cost.totals,
        "avg_ms": round(cost.mean_ms, 3),
        "max_ms": q.max_time_ms.map(|v| round(v, 3)),
        "cpu_ms_per_run": q.cpu_time_ms.filter(|_| q.executions > 0.0).map(|c| round(c / q.executions, 3)),
        "rows_per_run": q.rows_per_execution().map(|v| round(v, 1)),
        "reads_per_run": q.reads_per_execution().map(|v| round(v, 1)),
        "variant_family": q.variant_family,
        "plans": q.plans.len().max(usize::from(q.plan.is_some())),
        "object": q.object_name.as_deref().and_then(|name| policy.object_name(name)),
        "text": bounded_template(&policy.sql(&q.text), policy, TEXT_SHORT),
    })
}

pub fn top_queries(
    report: &Report,
    engine: culprit_model::ResolvedEngine,
    by: QueryOrder,
    limit: usize,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let Some(w) = report.snapshot.workload.as_ref() else {
        let note = report
            .summary
            .no_workload
            .as_deref()
            .map(|text| policy.opaque(text).to_owned())
            .unwrap_or_else(|| "This scan has no query history.".into());
        return json!({ "scan": scan_header(report, engine, policy, masker), "queries": [], "note": note });
    };
    json!({
        "scan": scan_header(report, engine, policy, masker),
        "queries": by.ranked(w, limit).into_iter().map(|q| query_row(w, q, policy)).collect::<Vec<_>>(),
    })
}

pub(super) fn no_query_history() -> Error {
    Error::not_found(culprit_model::t!("mcp.error.no_query_history"))
}

pub(super) fn missing_query(id: &str) -> Error {
    Error::not_found(culprit_model::t!("mcp.error.no_query", id = id))
        .with_hint(culprit_model::t!("mcp.error.no_query_hint"))
}

fn select_query<'a>(report: &'a Report, id: &str, public_id: &str) -> Result<(&'a Workload, &'a QueryStat)> {
    let workload = report.snapshot.workload.as_ref().ok_or_else(no_query_history)?;
    let query = workload.query(id).ok_or_else(|| missing_query(public_id))?;
    Ok((workload, query))
}

pub fn query_at_publication(
    report: &Report,
    id: &str,
    policy: SqlDisclosure,
    roster: &culprit_model::Roster,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let (w, q) = select_query(report, id, policy.opaque(id))?;
    let engine = culprit_workspace::resolve_report(report, roster)?.snapshot().engine();
    let policy = policy.for_owner(engine);
    let mut row = query_row(w, q, policy);
    row["text"] = json!(bounded_template(&policy.sql(&q.text), policy, TEXT_FULL));
    row["parameters"] = json!(q.parameters.as_deref().map(|text| policy.project(SqlFragment::Literal(text))));
    row["executions"] = json!(q.executions);
    row["total_ms"] = json!(round(q.total_time_ms, 1));
    row["stddev_ms"] = json!(q.stddev_time_ms.map(|v| round(v, 3)));
    row["first_seen"] = json!(q.first_seen);
    row["last_seen"] = json!(q.last_seen);
    // Fastest run and, where the engine keeps them (MySQL), percentiles, a run-time histogram and lock time.
    row["spread"] = json!(q.spread);
    // Failed and cancelled runs, planning and JIT time, log bytes and estimated row width, where the engine keeps them.
    row["costs"] = json!(q.costs);
    let ms = |v: Option<f64>| v.map(|v| round(v, 3));
    row["plan_variants"] = json!(
        q.plans
            .iter()
            .map(|p| json!({
                "plan_id": p.id,
                "executions": p.executions,
                "avg_ms": round(p.mean_time_ms, 3),
                "min_ms": ms(p.min_time_ms),
                "max_ms": ms(p.max_time_ms),
                "stddev_ms": ms(p.stddev_time_ms),
                "compiled_for": p.compiled.as_deref().filter(|_| policy.allows_original()),
                "last_seen": p.last_seen,
                "forced": p.is_forced,
            }))
            .collect::<Vec<_>>()
    );
    let summary = q
        .plan
        .as_ref()
        .map(|plan| PlanView::resolve(plan, roster).map(|view| plan_summary_in(view, policy)))
        .transpose()?;
    row["captured_plan"] = json!(summary);
    row["findings"] = json!(
        report
            .findings
            .iter()
            .filter(|f| f.queries.iter().any(|r| r.id == id))
            .map(|f| json!({ "id": mask_finding_id(f, policy, masker), "title": policy.opaque(&f.title), "severity": f.severity }))
            .collect::<Vec<_>>()
    );
    Ok(json!({ "scan": scan_header(report, engine, policy, masker), "query": row }))
}

fn plan_summary_in(view: PlanView<'_>, policy: SqlDisclosure) -> Value {
    plan_summary_with(
        view.wire(),
        culprit_plans::view::hottest_step_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
        ),
        plan_disclosure(view, policy),
    )
}

fn plan_summary_with(
    plan: &Plan,
    hot: Option<(&PlanNode, culprit_plans::view::StepShare)>,
    policy: SqlDisclosure,
) -> Value {
    json!({
        "kind": plan.kind,
        "hottest": hot.map(|(node, _)| node_label(node, policy)),
        "hottest_cost_pct": hot.map(|(_, share)| pct(share.fraction())),
        "warnings": warnings(plan),
    })
}

fn warnings(plan: &Plan) -> Vec<String> {
    let mut all = plan.warnings.clone();
    for node in plan.nodes() {
        for w in &node.warnings {
            if !all.contains(w) {
                all.push(*w);
            }
        }
    }
    all.into_iter().map(|w| w.label()).collect()
}

fn node_label(node: &PlanNode, policy: SqlDisclosure) -> String {
    let mut label = if policy.allows_original() { node.op.clone() } else { node.kind.public_operator().to_owned() };
    let (object, index) = policy.plan_labels(node);
    if let Some(object) = object {
        label.push(' ');
        label.push_str(&object);
    }
    if let Some(index) = index {
        label.push_str(&format!(" ({index})"));
    }
    label
}

fn plan_disclosure(view: PlanView<'_>, policy: SqlDisclosure) -> SqlDisclosure {
    policy.for_owner(view.policy())
}

fn plan_tree_in(view: PlanView<'_>, policy: SqlDisclosure) -> String {
    let policy = plan_disclosure(view, policy);
    let format = |plan| {
        culprit_plans::format_plan_tree_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(plan).portable(),
        )
    };
    if policy.allows_original() {
        return format(view);
    }

    let Ok(published) = culprit_model::disclosure::publish_plan(view.wire(), policy) else {
        return "…".into();
    };
    match PlanView::open(&published, view.policy()) {
        Ok(view) => format(view),
        Err(_) => "…".into(),
    }
}

pub fn plan_insights_in(view: PlanView<'_>, policy: SqlDisclosure) -> culprit_model::error::Result<Value> {
    let admitted = culprit_core::analysis::plan_presentation::insight_set_in(view)?;
    plan_insights_with(view, admitted.insights(), policy, |insight| admitted.stated_share(insight))
}

pub fn prepared_plan_insights(
    plan: &culprit_workspace::PreparedPlan,
    policy: SqlDisclosure,
) -> culprit_model::error::Result<Value> {
    plan_insights_with(plan.view(), plan.insights(), policy, |insight| plan.stated_share(insight))
}

fn plan_insights_with(
    view: PlanView<'_>,
    found: &culprit_model::plan::PlanInsights,
    policy: SqlDisclosure,
    stated_share: impl Fn(&culprit_model::plan::PlanInsight) -> Option<f64>,
) -> culprit_model::error::Result<Value> {
    let policy = plan_disclosure(view, policy);
    let plan = view.wire();
    let insights = found
        .items
        .iter()
        .map(|item| {
            let fix_sql = item.fix_sql.as_ref().map(|sql| policy.present_advice(sql)).transpose()?;
            Ok(json!({
                "rule": item.rule,
                "severity": item.severity,
                // Only a measured share belongs here. A ranking weight is not a measurement.
                "impact": stated_share(item).map(|s| round(s, 3)),
                "operators": item.nodes,
                "title": policy.opaque(&item.title),
                "detail": policy.opaque(&item.detail),
                "fix": policy.opaque(&item.fix),
                "fix_sql": fix_sql,
                "verify": policy.opaque(&item.verify),
            }))
        })
        .collect::<culprit_model::error::Result<Vec<_>>>()?;
    Ok(json!({
        "engine": plan.engine,
        "kind": plan.kind,
        "insights": insights,
        "note": found.note.as_deref().map(|text| policy.opaque(text)),
        "tree": plan_tree_in(view, policy),
    }))
}

pub fn plan_in(view: PlanView<'_>, policy: SqlDisclosure) -> culprit_model::error::Result<Value> {
    let admitted = culprit_core::analysis::plan_presentation::insight_set_in(view)?;
    Ok(plan_with_insights(view, admitted.insights(), policy))
}

pub fn prepared_plan(plan: &culprit_workspace::PreparedPlan, policy: SqlDisclosure) -> Value {
    let view = plan.view();
    let mut value = plan_with_insights(view, plan.insights(), policy);
    if let Some(note) = plan.acquisition_note() {
        value["note"] = json!(plan_disclosure(view, policy).opaque(note));
    }
    value
}

fn plan_with_insights(view: PlanView<'_>, found: &culprit_model::plan::PlanInsights, policy: SqlDisclosure) -> Value {
    let plan = view.wire();
    let mut value = plan_value(view, found, policy);
    if let Some(summary) = culprit_model::actual::actual_summary_in(view) {
        value["actual"] = json!({
            "elapsed_ms": summary.elapsed_ms.map(|v| round(v, 1)),
            "cpu_ms": summary.cpu_ms.map(|v| round(v, 1)),
            "logical_reads": summary.logical_reads,
            "physical_reads": summary.physical_reads,
            "rows": summary.rows,
            "memory_granted_kb": summary.memory_granted_kb,
            "memory_used_kb": summary.memory_used_kb,
            "spilled": summary.spilled,
            "slowest_operator": summary.slowest_node,
            "slowest_operator_ms": summary.slowest_ms.map(|v| round(v, 1)),
            "worst_estimate_operator": summary.worst_estimate_node,
            "worst_estimate_factor": summary.worst_estimate.map(|v| round(v, 1)),
            "shares": if culprit_model::plan::actual::self_times(plan).is_some() { "share of the time" } else { "share of the estimated cost" },
            "last_ran": plan.facts().last_run_at,
        });
    }
    value
}

pub fn progress_at_publication(
    progress: &culprit_core::QueryProgress,
    plan: Option<PlanView<'_>>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    roster: &culprit_model::Roster,
) -> Result<Value> {
    let tree = plan.map(|view| plan_tree_in(view, policy));
    let label = |id: u32| {
        plan.and_then(|view| {
            view.wire()
                .nodes()
                .into_iter()
                .find(|node| node.id == id)
                .map(|node| node_label(node, plan_disclosure(view, policy)))
        })
    };
    let page_server_reads_report = progress
        .page_server_reads_report
        .as_deref()
        .map(|report| culprit_workspace::presentation::waits::wire::page_server_reads::explanation(report, policy));
    let mut disclosed = progress.clone();
    culprit_workspace::presentation::disclosure::query_progress(&mut disclosed, policy, masker, roster)?;
    Ok(json!({
        "session": disclosed.session,
        "running": disclosed.running,
        "state": disclosed.state,
        "wait": disclosed.wait,
        "elapsed_ms": disclosed.elapsed_ms,
        "cpu_ms": disclosed.cpu_ms,
        "logical_reads": disclosed.logical_reads,
        "page_server_reads": disclosed.page_server_reads,
        "page_server_reads_report": page_server_reads_report,
        "rows_examined": disclosed.rows_examined,
        "percent": disclosed.estimate.as_ref().map(|estimate| round(estimate.fraction() * 100.0, 1)),
        "percent_basis": disclosed.estimate.as_ref().map(|estimate| estimate.basis()),
        "phase": disclosed.phase,
        "phase_percent": disclosed.phase_percent.map(|p| round(p * 100.0, 1)),
        "phase_percent_basis": disclosed.phase_percent_basis,
        "request_key": disclosed.request_key,
        "session_context": disclosed.session_context,
        "current_work": disclosed.current_work,
        "current_work_report": disclosed.current_work_report,
        "busiest_operator": disclosed.hot_node.and_then(label),
        "operators": disclosed.nodes.iter().map(|n| json!({
            "id": n.node_id,
            "operator": label(n.node_id),
            "state": n.state,
            "rows": n.rows,
            "estimated_rows": n.est_rows.map(|rows| round(rows, 0)),
        })).collect::<Vec<_>>(),
        "plan": tree,
        "note": disclosed.note,
        "statement": disclosed.statement.as_deref().map(|sql| bounded_template(sql, policy, 2000)),
    }))
}

fn plan_value(view: PlanView<'_>, found: &culprit_model::plan::PlanInsights, policy: SqlDisclosure) -> Value {
    let policy = plan_disclosure(view, policy);
    let plan = view.wire();
    json!({
        "insights": found.items.iter().map(|i| json!({
            "rule": i.rule,
            "severity": i.severity,
            "operators": i.nodes,
            "title": policy.opaque(&i.title),
        })).collect::<Vec<_>>(),
        "engine": plan.engine,
        "kind": plan.kind,
        "total_cost": round(plan.total_cost, 4),
        "operators": plan.nodes().len(),
        "virtual_indexes": (!plan.facts().virtual_indexes.is_empty()).then(|| {
            plan.facts().virtual_indexes.iter().filter_map(|name| policy.plan_schema_object(name)).collect::<Vec<_>>().join(", ")
        }),
        "current_type_schema": culprit_workspace::presentation::plan_schema::type_schema(view, policy),
        "warnings": warnings(plan),
        "index_hints": plan.index_hints.iter().map(|h| policy.plan_index_hint(h)).map(|h| json!({
            "target": h.target,
            "equality": h.equality,
            "inequality": h.inequality,
            "include": h.include,
            "estimated_improvement_pct": round(h.impact_pct, 1),
        })).collect::<Vec<_>>(),
        "tree": plan_tree_in(view, policy),
    })
}

pub(super) fn redact_live_statements(live: &mut LiveState, policy: SqlDisclosure) {
    fn redact_session(session: &mut Session, policy: SqlDisclosure) {
        if let Some(sql) = &mut session.sql {
            *sql = policy.sql(sql).into_owned();
        }
    }

    fn redact_node(node: &mut BlockNode, policy: SqlDisclosure) {
        if let Some(session) = &mut node.context {
            redact_session(session, policy);
        }
        for child in &mut node.children {
            redact_node(child, policy);
        }
    }

    for session in &mut live.sessions {
        redact_session(session, policy);
    }
    if let Some(blocking) = &mut live.blocking {
        for chain in &mut blocking.chains {
            redact_node(&mut chain.tree, policy);
        }
    }
}

pub fn live(live: &LiveState, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let mut sessions: Vec<_> = live.sessions.iter().collect();
    sessions.sort_by(|a, b| {
        b.blocked_by
            .is_some()
            .cmp(&a.blocked_by.is_some())
            .then(b.elapsed_ms.unwrap_or(0.0).total_cmp(&a.elapsed_ms.unwrap_or(0.0)))
    });
    let blocking: Vec<&str> = live.sessions.iter().filter_map(|s| s.blocked_by.as_deref()).collect();
    json!({
        "taken_at": live.taken_at,
        "sessions_total": live.sessions.len(),
        "blocked": live.sessions.iter().filter(|s| s.blocked_by.is_some()).count(),
        "sessions": sessions.into_iter().take(50).map(|s| json!({
            "id": masker.mask_if(policy, SensitiveKind::SessionId, &s.id),
            "state": s.state,
            "user": masker.mask_opt(policy, SensitiveKind::LoginName, s.user.as_deref()),
            "application": masker.mask_opt(policy, SensitiveKind::NativeIdentity, s.application.as_deref()),
            "elapsed_ms": s.elapsed_ms.map(|v| round(v, 0)),
            "wait": s.wait,
            "wait_ms": s.wait_ms.map(|v| round(v, 0)),
            "blocked_by": masker.mask_opt(policy, SensitiveKind::SessionId, s.blocked_by.as_deref()),
            "blocking_others": blocking.contains(&s.id.as_str()).then_some(true),
            "transaction_ms": s.transaction_ms.map(|v| round(v, 0)),
            "sql": s.sql.as_deref().map(|t| bounded_template(&policy.sql(t), policy, TEXT_SHORT)),
        })).collect::<Vec<_>>(),
        "waits": live.waits.iter().take(10).map(|w| json!({ "category": w.category, "type": w.wait_type, "ms": w.measured_wait_ms().map(|ms| round(ms, 0)) })).collect::<Vec<_>>(),
    })
}

/// A user may select a table using a name from the list or SQL identifier syntax.
/// Resolve that selector once. The returned catalog spelling owns every evidence join.
fn selected_tables<'a>(
    tables: &'a [culprit_core::TableStat],
    wanted: &str,
    owner: culprit_model::ResolvedEngine,
) -> Vec<&'a culprit_core::TableStat> {
    let exact: Vec<_> = tables
        .iter()
        .filter(|table| {
            qualified_subject(&table.schema, &table.name) == wanted || qualified_subject("", &table.name) == wanted
        })
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    let Some(parts) = culprit_model::dialect::catalog_identifier_parts_for_grammar(owner.grammar(), wanted) else {
        return Vec::new();
    };
    tables
        .iter()
        .filter(|table| match parts.as_slice() {
            [name] => name.could_name(&table.name),
            [schema, name] => schema.could_name(&table.schema) && name.could_name(&table.name),
            _ => false,
        })
        .collect()
}

pub fn tables(
    report: &Report,
    engine: culprit_model::ResolvedEngine,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let s = &report.snapshot;
    let mut indexes: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for i in &s.indexes {
        *indexes.entry((&i.schema, &i.table)).or_default() += 1;
    }
    let mut tables: Vec<_> = s.tables.iter().collect();
    tables.sort_by(|a, b| b.total_bytes.unwrap_or(0.0).total_cmp(&a.total_bytes.unwrap_or(0.0)));
    json!({
        "scan": scan_header(report, engine, policy, masker),
        "tables": tables.into_iter().take(300).map(|t| json!({
            "table": qualified_subject(&t.schema, &t.name),
            "rows": t.rows,
            "size": t.total_bytes.map(format::bytes),
            "indexes": indexes.get(&(t.schema.as_str(), t.name.as_str())).copied().unwrap_or(0),
            "primary_key": t.has_primary_key,
        })).collect::<Vec<_>>(),
    })
}

pub fn table_at_publication(
    report: &Report,
    wanted: &str,
    owner: culprit_model::ResolvedEngine,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let s = &report.snapshot;
    culprit_model::ResolvedServer::open(&s.server, owner)?;
    let policy = policy.for_owner(owner);
    let native_catalog = NativeCatalog::from_snapshot(s, owner);
    let matches = selected_tables(&s.tables, wanted, owner);
    let t = match matches.as_slice() {
        [one] => *one,
        [] => {
            return Err(Error::not_found(culprit_model::t!("mcp.error.no_table", wanted = policy.opaque(wanted)))
                .with_hint(culprit_model::t!("mcp.error.no_table_hint")));
        }
        many => {
            let names: Vec<String> = many.iter().map(|t| qualified_subject(&t.schema, &t.name)).collect();
            return Err(Error::invalid(culprit_model::t!(
                "mcp.error.ambiguous_table",
                wanted = policy.opaque(wanted),
                tables = names.join(", ")
            )));
        }
    };
    let mine = |schema: &str, table: &str| schema == t.schema && table == t.name;
    let usage = index_usage(report, t, policy);
    let columns: Vec<Value> = {
        let mut cols: Vec<_> = s.columns.iter().filter(|c| mine(&c.schema, &c.table)).collect();
        cols.sort_by_key(|c| c.ordinal);
        cols.into_iter()
            .map(|c| json!({ "name": c.name, "type": policy.expression(&c.data_type), "nullable": c.nullable, "default": c.default.as_deref().map(|sql| policy.expression(sql)), "generated": c.generated.then_some(true) }))
            .collect()
    };
    let indexes: Vec<Value> = s
        .indexes
        .iter()
        .filter(|i| mine(&i.schema, &i.table))
        .map(|i| -> Result<Value> {
            let configuration = culprit_core::analysis::index_configuration::explain_index(s, i)?
                .as_ref()
                .map(|config| culprit_workspace::presentation::waits::wire::index_configuration::value_with(config, policy, masker));
            let used_by = usage.get(i.name.as_str()).map(Vec::as_slice).unwrap_or_default();
            Ok(json!({
                "name": i.name,
                "kind": i.kind,
                "persisted_configuration":configuration,
                "columnstore_configuration": native_catalog.as_ref().and_then(|catalog| catalog.columnstore_configuration(i)),
                "columns": i.columns,
                "include": (!i.include.is_empty()).then_some(&i.include),
                "filter": i.filter.as_deref().map(|sql| policy.expression(sql)),
                "unique": i.is_unique,
                "primary_key": i.is_primary_key.then_some(true),
                "disabled": i.is_disabled.then_some(true),
                "size": i.size_bytes.map(format::bytes),
                "reads": i.reads,
                "writes": i.writes,
                "last_read": i.last_read,
                "used_by_captured_plans": used_by,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let foreign_keys: Vec<Value> = s
        .foreign_keys
        .iter()
        .filter(|f| mine(&f.schema, &f.table))
        .map(|f| {
            let mut obj = json!({
                "name": f.name,
                "columns": f.columns,
                "references": format!("{}.{}({})", f.ref_schema, f.ref_table, f.ref_columns.join(", ")),
            });
            if let Some(rule) = &f.delete_rule {
                obj["delete_rule"] = json!(rule);
            }
            obj
        })
        .collect();
    let referenced_by: Vec<Value> = s
        .foreign_keys
        .iter()
        .filter(|f| mine(&f.ref_schema, &f.ref_table))
        .map(|f| {
            let mut obj = json!({
                "name": f.name,
                "from": format!("{}.{}({})", f.schema, f.table, f.columns.join(", ")),
                "columns": f.ref_columns,
            });
            if let Some(rule) = &f.delete_rule {
                obj["delete_rule"] = json!(rule);
            }
            obj
        })
        .collect();
    let triggers: Vec<Value> = t
        .storage
        .as_ref()
        .map(|st| {
            st.parsed_options().triggers().map(|(name, events)| json!({ "name": name, "events": events })).collect()
        })
        .unwrap_or_default();
    let partition_bounds: Vec<&str> =
        t.storage.as_ref().map(|st| st.parsed_options().partition_bounds().collect()).unwrap_or_default();
    let planned = s.workload.as_ref().map(|w| w.queries.iter().filter(|q| q.plan.is_some()).count()).unwrap_or(0);
    let mut out = json!({
        "scan": scan_header(report, owner, policy, masker),
        "table": qualified_subject(&t.schema, &t.name),
        "rows": t.rows,
        "size": t.total_bytes.map(format::bytes),
        "writes": json!({ "inserts": t.inserts, "updates": t.updates, "deletes": t.deletes }),
        "columns": columns,
        "indexes": indexes,
        "foreign_keys": foreign_keys,
        "note": culprit_model::t!("mcp.table.captured_plans_note", planned = planned.to_string()),
    });
    if let Some(configuration) = native_catalog.as_ref().and_then(|catalog| catalog.table_configuration(t)) {
        out["storage_configuration"] = configuration;
    }
    if let Some(enrollment) = native_catalog.as_ref().and_then(|catalog| catalog.change_data_capture(t)) {
        out["change_data_capture"] = enrollment;
    }
    if let Some(configuration) = culprit_core::analysis::index_configuration::explain_heap(s, t)? {
        out["heap_configuration"] = culprit_workspace::presentation::waits::wire::index_configuration::value_with(
            &configuration,
            policy,
            masker,
        );
    }
    if let Some(temporal) = culprit_workspace::presentation::catalog::table_temporal(s, t, policy)? {
        out["temporal_configuration"] = temporal;
    }
    if let Some(full_text) = culprit_workspace::presentation::catalog::table_full_text(s, t, policy)? {
        out["full_text"] = full_text;
    }
    if !referenced_by.is_empty() {
        out["referenced_by"] = json!(referenced_by);
    }
    if !triggers.is_empty() {
        out["triggers"] = json!(triggers);
    }
    if let Some(parent) = &t.partition_of {
        out["partition_of"] = json!(parent);
    }
    if !partition_bounds.is_empty() {
        out["partition_bounds"] = json!(partition_bounds.iter().map(|sql| policy.expression(sql)).collect::<Vec<_>>());
    }
    Ok(out)
}

/// For each index on the table: which captured query plans read it, and with which operators.
fn index_usage<'a>(
    report: &'a Report,
    table: &culprit_core::TableStat,
    policy: SqlDisclosure,
) -> BTreeMap<&'a str, Vec<Value>> {
    let mut out: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let Some(workload) = report.snapshot.workload.as_ref() else { return out };
    if report.summary.index_usage.is_empty() {
        return out;
    }
    let lookup = culprit_checks::summary::index_usage_lookup(&workload.queries);
    for item in &report.summary.index_usage {
        if item.schema != table.schema || item.table != table.name {
            continue;
        }
        let Some(query) = lookup(&item.query_id) else { continue };
        out.entry(&item.index).or_default().push(json!({
            "query_id": item.query_id,
            "db_time_pct": pct(workload.statement_share(query)),
            "operators": item.ops.iter().map(|text| policy.opaque(text)).collect::<Vec<_>>(),
        }));
    }
    out
}

pub fn result_set(rs: &ResultSet) -> Value {
    let rows: Vec<Vec<Value>> = rs
        .rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|cell| match cell {
                    Value::String(s) if s.chars().count() > CELL => {
                        Value::String(format!("{}…", s.chars().take(CELL).collect::<String>()))
                    }
                    other => other.clone(),
                })
                .collect()
        })
        .collect();
    json!({
        "columns": rs.columns,
        "rows": rows,
        "truncated": rs.truncated,
        "elapsed_ms": round(rs.elapsed_ms, 1),
        "messages": rs.messages,
    })
}

/// What changed between two periods, compact: statuses, runs and time per run on both sides, plan switches.
pub fn changes(
    c: &Changes,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    roster: &culprit_model::Roster,
) -> Result<Value> {
    let mut disclosed = c.clone();
    culprit_workspace::presentation::disclosure::changes(&mut disclosed, policy, masker, roster)?;
    let side = |s: &Option<culprit_model::changes::PeriodStats>| {
        s.as_ref().map(|s| {
            json!({
                "runs": s.executions,
                "avg_ms": s.mean_ms.map(|mean| round(mean, 3)),
                "total_ms": s.total_ms.map(|total| round(total, 1)),
            })
        })
    };
    Ok(json!({
        "connection": disclosed.connection,
        "source": disclosed.source,
        "population": disclosed.population,
        "recent": disclosed.recent,
        "baseline": disclosed.baseline,
        "baseline_coverage": round(disclosed.baseline_coverage, 2),
        "summary": disclosed.summary,
        "min_runs": disclosed.min_executions,
        "threshold": disclosed.threshold,
        "notes": disclosed.periods_from_scans.iter().chain(&disclosed.notes).collect::<Vec<_>>(),
        "unchanged": disclosed.unchanged,
        "queries": disclosed
            .queries
            .iter()
            .map(|q| json!({
                "query_id": q.query_id,
                "status": q.status,
                "headline": q.headline,
                "ratio": q.ratio.map(|r| round(r, 2)),
                "impact_ms": round(q.impact_ms, 1),
                "recent_db_time_pct": pct(q.recent_share),
                "baseline": side(&q.baseline),
                "recent": side(&q.recent),
                "plan_switch": q.plan_switch.as_ref().map(|plan| json!({
                    "from": plan.from,
                    "to": plan.to,
                    "from_label": plan.from_label,
                    "to_label": plan.to_label,
                    "at": plan.at,
                    "what": plan.what,
                })),
                "reason": q.reason,
                "may_be_explained_by": q.context.iter().map(|link| json!({
                    "event": link.event,
                    "why": link.why,
                    "strong": link.strong,
                })).collect::<Vec<_>>(),
                "text": bounded_template(&q.text, policy, 400),
            }))
            .collect::<Vec<_>>(),
        "events": disclosed.events.iter().map(event_value).collect::<Vec<_>>(),
    }))
}

/// One timeline event, compact: exact `at`, or `after`..`at` when Culprit noticed it between two scans.
fn event_value(e: &culprit_core::ChangeEvent) -> Value {
    let mut v = json!({
        "id": e.id,
        "kind": e.kind,
        "title": clip(e.title.text(), 300),
        "at": e.at,
        "source": e.source,
    });
    let map = v.as_object_mut().expect("object");
    for (key, value) in [("after", &e.after), ("until", &e.until)] {
        if let Some(value) = value {
            map.insert(key.into(), json!(clip(value, 200)));
        }
    }
    if let Some(table) = &e.table {
        map.insert("table".into(), json!(clip(&table.qualified(), 200)));
    }
    for (key, value) in [("object", &e.object), ("by", &e.by)] {
        if let Some(value) = value {
            map.insert(key.into(), json!(clip(value, 200)));
        }
    }
    if let Some(detail) = &e.detail {
        map.insert("detail".into(), json!(clip(detail.text(), 400)));
    }
    if e.action.is_some() {
        map.insert("action".into(), json!(e.action));
    }
    if e.minor {
        map.insert("minor".into(), json!(true));
    }
    v
}

fn event(e: &culprit_core::ChangeEvent, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let mut disclosed = e.clone();
    culprit_workspace::presentation::disclosure::change_event(&mut disclosed, policy, masker);
    event_value(&disclosed)
}

pub fn events(log: &culprit_workspace::EventLog, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    json!({
        "connection": log.connection,
        "start": log.start,
        "end": log.end,
        "events": log.events.iter().map(|e| event(e, policy, masker)).collect::<Vec<_>>(),
        "notes": log.notes.iter().map(|note| policy.opaque(note)).collect::<Vec<_>>(),
    })
}

/// Each metric as average, worst and limit rather than every point; the episodes carry the times.
pub fn cloud(s: &culprit_model::cloud::CloudSignals, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let metrics: Vec<Value> = s
        .series
        .iter()
        .filter(|m| !m.points.is_empty())
        .map(|m| {
            let values: Vec<f64> = m.points.iter().map(|p| p.value).collect();
            let mean = values.iter().sum::<f64>() / values.len() as f64;
            let worst = if m.floor {
                values.iter().copied().fold(f64::INFINITY, f64::min)
            } else {
                values.iter().copied().fold(f64::NEG_INFINITY, f64::max)
            };
            let latest = m.points.last().map(|p| round(p.value, 2));
            json!({
                "metric": m.metric,
                "label": policy.opaque(&m.label),
                "unit": m.unit,
                "avg": round(mean, 2),
                if m.floor { "min" } else { "max" }: round(worst, 2),
                "latest": latest,
                "limit": m.limit.map(|l| round(l, 2)),
                "limit_label": m.limit_label.as_deref().map(|label| policy.opaque(label)),
            })
        })
        .collect();
    let episodes: Vec<Value> = s
        .episodes
        .iter()
        .map(|ep| {
            if policy.allows_original() {
                json!(ep)
            } else {
                let mut redacted = ep.clone();
                redacted.title = policy.opaque(&redacted.title).to_owned();
                redacted.detail = policy.opaque(&redacted.detail).to_owned();
                json!(redacted)
            }
        })
        .collect();
    json!({
        "provider": s.provider,
        "service": s.service,
        "resource": masker.mask_if(policy, SensitiveKind::HostEndpoint, &s.resource),
        "tier": s.tier.as_deref().map(|tier| policy.opaque(tier)),
        "start": s.start,
        "end": s.end,
        "period_seconds": s.period_seconds,
        "summary": policy.opaque(&s.summary),
        "episodes": episodes,
        "metrics": metrics,
        "notes": s.notes.iter().map(|note| policy.opaque(note)).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
fn query_in(report: &Report, id: &str, access: AgentAccess, roster: &culprit_model::Roster) -> Result<Value> {
    select_query(report, id, access.selector_for_error(id))?;
    let engine = roster.require(&report.snapshot.server.engine)?;
    query_at_publication(report, id, test_policy(engine, access), roster, &IdentityMasker::unstamped())
}

#[cfg(test)]
fn test_policy(engine: culprit_model::ResolvedEngine, access: AgentAccess) -> SqlDisclosure {
    struct TestGrant(AgentAccess);
    impl culprit_model::disclosure::QueryAccess for TestGrant {
        fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
            self.0 == AgentAccess::Query
        }
    }
    SqlDisclosure::at_publication(engine, &TestGrant(access))
}

#[cfg(test)]
pub(crate) fn table(report: &Report, wanted: &str) -> Result<Value> {
    let engine = culprit_portable_roster::builtin_roster().require(&report.snapshot.server.engine)?;
    table_at_publication(report, wanted, engine, test_policy(engine, AgentAccess::Query), &IdentityMasker::unstamped())
}

#[cfg(test)]
mod tests {
    use culprit_portable_roster::BuiltinPlan as Plan;

    use super::*;

    #[test]
    fn imported_query_selection_refuses_blank_and_ambiguous_ids_without_exposing_them() {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let mut planned = report.snapshot.queries()[0].clone();
        assert!(planned.plan.is_some());
        planned.id = "private-query-selector".into();
        let mut peer = planned.clone();
        peer.plan = None;
        let mut distinct = peer.clone();
        distinct.id = planned.id.to_uppercase();
        let mut blank = peer.clone();
        blank.id = "  ".into();
        let id = planned.id.clone();
        report.snapshot.workload.as_mut().unwrap().queries = vec![planned, peer, distinct, blank];
        for _ in 0..2 {
            let expected = missing_query(culprit_model::REDACTED_PLACEHOLDER);
            for selector in [id.as_str(), "  "] {
                let refusal = query_in(&report, selector, AgentAccess::Stats, &roster).unwrap_err();
                assert_eq!(refusal.code, expected.code);
                assert_eq!(refusal.message, expected.message);
            }
            let (_, selected) = select_query(&report, &id.to_uppercase(), "public").unwrap();
            assert_eq!(selected.id, id.to_uppercase());
            report.snapshot.workload.as_mut().unwrap().queries.reverse();
        }
    }

    #[test]
    fn query_view_admits_the_report_before_rendering_but_after_selection() {
        let report: Report = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let id = &report.snapshot.queries()[0].id;
        let full = culprit_portable_roster::builtin_roster();
        let admitted = query_in(&report, id, AgentAccess::Stats, &full).unwrap();
        assert_eq!(admitted["query"]["id"], "7");
        assert_eq!(admitted["query"]["executions"], 1200.0);
        assert!(admitted["query"]["captured_plan"].is_object());

        let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
        let missing = missing_query(culprit_model::REDACTED_PLACEHOLDER);
        let scoped_missing = query_in(&report, "absent", AgentAccess::Stats, &excluded).unwrap_err();
        assert_eq!((missing.code, missing.message), (scoped_missing.code, scoped_missing.message));
        let error = query_in(&report, id, AgentAccess::Stats, &excluded).unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }

    #[test]
    fn request_page_server_transport_keeps_exact_native_text_and_omits_numeric_placeholders() {
        let mut observed = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::MSSQL,
            "2020-01-01T12:00:00Z".into(),
        );
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&observed.engine).unwrap();
        observed.running = Some(true);
        observed.page_server_reads = Some("9007199254740993".into());
        observed.page_server_reads_report =
            Some(Box::new(culprit_mssql_portable::reports::page_reads::PageServerReadExplanation {
                availability: culprit_mssql_portable::reports::page_reads::PageServerReadAvailability::Available,
                title: "Native request evidence".into(),
                summary: "One original request lifetime".into(),
                metrics: vec![culprit_model::Metric::said_text(
                    "view.page_server_reads.request.count",
                    "9007199254740993",
                )],
                limitations: vec!["No statement, storage, time or cache-miss attribution".into()],
                investigate: "Separate native observations".into(),
                verify: "Unknown without request identity".into(),
            }));
        let masker = IdentityMasker::unstamped();
        let value =
            progress_at_publication(&observed, None, SqlDisclosure::redacted(engine), &masker, &roster).unwrap();
        assert_eq!(value["page_server_reads"], "9007199254740993");
        assert_eq!(
            value["page_server_reads_report"],
            culprit_workspace::presentation::waits::wire::page_server_reads::explanation(
                observed.page_server_reads_report.as_deref().unwrap(),
                SqlDisclosure::redacted(engine),
            ),
        );
        assert_eq!(value["page_server_reads_report"]["metrics"][0]["text"], "9007199254740993");
        assert!(value["page_server_reads_report"]["metrics"][0].get("value").is_none());
        assert!(value["page_server_reads_report"].get("scope").is_none());
        observed.page_server_reads = None;
        observed.page_server_reads_report = None;
        let value =
            progress_at_publication(&observed, None, SqlDisclosure::redacted(engine), &masker, &roster).unwrap();
        assert!(value["page_server_reads"].is_null() && value["page_server_reads_report"].is_null());
    }

    #[test]
    fn mcp_query_progress_follows_the_shared_page_server_read_rule() {
        let mut observed = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_portable_roster::engine_ids::MSSQL,
            "2020-01-01T12:00:00Z".into(),
        );
        observed.page_server_reads = Some("12 pages".into());
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&observed.engine).unwrap();
        let masker = IdentityMasker::unstamped();
        let policy = SqlDisclosure::redacted(owner);
        let value = progress_at_publication(&observed, None, policy, &masker, &roster).unwrap();
        let mut disclosed = observed.clone();
        culprit_workspace::presentation::disclosure::query_progress(&mut disclosed, policy, &masker, &roster).unwrap();
        assert_eq!(
            value["page_server_reads"],
            json!(disclosed.page_server_reads),
            "MCP query_progress must publish the shared disclosure count, not a second copy of the rule"
        );
        assert_ne!(value["page_server_reads"], "12 pages");
    }

    #[test]
    fn progress_masks_the_statement_for_stats_without_changing_the_observation() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let mut progress = culprit_core::QueryProgress::unobserved("42", engine.id(), "2020-01-01T12:00:00Z".into());
        progress.statement = Some("SELECT 'fixture-value'".into());
        progress.elapsed_ms = Some(42.0);

        let masker = IdentityMasker::unstamped();
        let mut query =
            progress_at_publication(&progress, None, test_policy(engine, AgentAccess::Query), &masker, &roster)
                .unwrap();
        let stats = progress_at_publication(&progress, None, test_policy(engine, AgentAccess::Stats), &masker, &roster)
            .unwrap();
        assert_eq!(query["session"], "42");
        assert_eq!(stats["session"], culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(query["statement"], "SELECT 'fixture-value'");
        assert_eq!(stats["statement"], "SELECT '?'");
        assert_eq!(stats["elapsed_ms"], 42.0);
        query["session"] = json!(culprit_model::REDACTED_PLACEHOLDER);
        query["statement"] = json!("SELECT '?'");
        assert_eq!(stats, query);
    }

    #[test]
    fn plan_forcing_distinguishes_native_false_true_and_unknown() {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let id = report
            .snapshot
            .workload
            .as_ref()
            .unwrap()
            .queries
            .iter()
            .find(|query| !query.plans.is_empty())
            .unwrap()
            .id
            .clone();
        for state in [None, Some(false), Some(true)] {
            let workload = report.snapshot.workload.as_mut().unwrap();
            let selected = workload.queries.iter_mut().find(|query| query.id == id).unwrap();
            for plan in &mut selected.plans {
                plan.is_forced = state;
            }
            let value = query_in(&report, &id, AgentAccess::Query, &culprit_portable_roster::builtin_roster()).unwrap();
            let variants = value["query"]["plan_variants"].as_array().unwrap();
            assert!(!variants.is_empty());
            assert!(variants.iter().all(|plan| plan["forced"] == json!(state)));
        }
    }

    #[test]
    fn timeline_event_projection_reads_explicit_words_without_exposing_saved_catalog_authority() {
        let recorded = culprit_model::i18n::scope("fr", || {
            culprit_core::ChangeEvent::new(
                culprit_model::events::EventKind::Restart,
                culprit_model::events::EventSource::Database,
                "native-instance",
                "2026-11-21T10:00:00Z",
                culprit_model::message!("engine.history.restarted"),
            )
            .detail("native <detail>")
        });
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let value = event(&recorded, test_policy(engine, AgentAccess::Query), &IdentityMasker::unstamped());
        assert_eq!(value["id"], recorded.id);
        assert_eq!(value["at"], recorded.at);
        assert_eq!(value["source"], "database");
        assert_eq!(value["title"], recorded.title.text());
        assert_eq!(value["detail"], "native <detail>");
        assert!(value["title"].is_string());
        assert!(value.get("title_message").is_none());
        assert!(value.get("detail_message").is_none());
        assert!(!value.to_string().contains("engine.history.restarted"));
    }

    #[test]
    fn clipping_collapses_whitespace_and_marks_the_cut() {
        assert_eq!(clip("SELECT  a,\n  b\tFROM t", 100), "SELECT a, b FROM t");
        assert_eq!(clip("abcdef", 3), "abc…");
    }

    #[test]
    fn a_step_the_plan_puts_no_cost_on_gets_no_share() {
        // MySQL costs the scan and not the filesort above it: the scan isn't "100%" of the work, nor the hottest step.
        let text = std::fs::read_to_string(format!("{}/../../fixtures/mysql-demo.json", env!("CARGO_MANIFEST_DIR")))
            .expect("fixture");
        let snapshot: culprit_core::SnapshotDraft = serde_json::from_str(&text).expect("snapshot");
        let plan =
            snapshot.workload.as_ref().and_then(|w| w.query("19bd4ff468839ea3")?.plan.clone()).expect("its plan");
        let roster = culprit_portable_roster::builtin_roster();
        let view = PlanView::resolve(&plan, &roster).unwrap();
        let tree = plan_tree_in(view, test_policy(roster.require(&view.id()).unwrap(), AgentAccess::Query));
        assert!(!tree.contains('%'), "{tree}");
        assert!(tree.contains("has no cost of its own in the plan, so no share is given"), "{tree}");
        let summary = plan_summary_in(view, SqlDisclosure::redacted(view.policy()));
        assert!(summary["hottest"].is_null() && summary["hottest_cost_pct"].is_null(), "{summary}");
    }

    #[test]
    fn published_plan_labels_hints_and_insights_obey_the_same_owner_policy() {
        use culprit_model::disclosure::{project_insights, publish_plan};
        use culprit_model::plan::{
            InsightArea, InsightDraft, PlanIndexHint, PlanInsights, PlanRelationName, PlanRuleId, SqlIdent,
        };

        let roster = culprit_portable_roster::builtin_roster();
        let source = culprit_workspace::plan_io::read(
            include_str!("../../culprit-workspace/tests/plans/mssql-scan.sqlplan"),
            &roster,
        )
        .unwrap();
        let owner = roster.require(&source.engine).unwrap();
        let scope = owner.plan_policy();
        let stats = SqlDisclosure::redacted(scope);
        let granted = test_policy(owner, AgentAccess::Query);
        let mut plan = source.portable().clone();
        let target = PlanRelationName {
            catalog: Some(SqlIdent::new("CANARY_CATALOG").unwrap()),
            schema: Some(SqlIdent::new("shop").unwrap()),
            relation: SqlIdent::new("orders").unwrap(),
        };
        plan.root.names.relation = Some(target.clone());
        plan.root.names.partition_parent = Some(target.clone());
        plan.root.names.index = Some(SqlIdent::new("customer index").unwrap());
        plan.root.names.alias = Some(SqlIdent::new("\u{202e}CANARY_ALIAS").unwrap());
        plan.root.object = Some("CANARY_CATALOG.shop.orders".into());
        plan.root.index = Some("ix;CANARY_INDEX".into());
        let hint = PlanIndexHint {
            target: Some(target),
            equality: vec![SqlIdent::new("customer_id").unwrap(), SqlIdent::new("\u{202e}CANARY_COLUMN").unwrap()],
            inequality: vec![],
            include: vec![],
            impact_pct: 50.0,
        };
        let foreign = culprit_workspace::plan_io::read(
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5}}"#,
            &roster,
        )
        .unwrap();
        let mut mixed = foreign.portable().clone();
        assert!(Plan::new(mixed.clone()).is_ok());
        mixed.index_hints.push(hint.clone());
        assert!(Plan::new(mixed).is_err(), "Showplan hints require their native owner at admission");
        plan.index_hints = vec![hint.clone()];
        let fix_sql =
            scope.index_advice(&["CANARY_CATALOG", "shop", "orders"], &["customer_id".into()], &[], None).unwrap();
        let mut item =
            InsightDraft::new(PlanRuleId::from_static("missing-index"), InsightArea::Index, 0.5, vec![plan.root.id]);
        item.fix_sql = Some(fix_sql);
        item.index_hint = Some(hint);
        item.title = "CANARY_TITLE".into();
        plan.insights = Some(PlanInsights { items: vec![item.finish(&plan, &scope)], ..Default::default() });
        let wire = Plan::new(plan).unwrap();
        let view = PlanView::resolve(&wire, &roster).unwrap();
        let insights = wire.insights.as_ref().unwrap();
        let public = publish_plan(&wire, stats).unwrap();
        let projected = serde_json::to_value(&public).unwrap();
        assert!(!projected.to_string().contains("CANARY"), "{projected}");
        assert_eq!(public.root.object.as_deref(), Some("shop.orders"));
        assert!(public.root.index.is_none());
        assert_eq!(public.root.names.partition_parent.as_ref().unwrap().schema.as_ref().unwrap().as_str(), "shop");
        let labels = node_label(&wire.root, stats);
        assert!(labels.contains("shop.orders") && labels.contains("[customer index]"), "{labels}");
        assert!(!labels.contains("CANARY"));
        let summary = plan_value(view, insights, stats);
        assert!(!summary.to_string().contains("CANARY"), "{summary}");
        assert_eq!(summary["index_hints"][0]["equality"], json!(["customer_id"]));
        assert_eq!(summary["index_hints"][0]["target"]["schema"], "shop");
        let result = plan_insights_with(view, insights, stats, |_| Some(0.5)).unwrap();
        assert!(!result.to_string().contains("CANARY"), "{result}");
        assert!(result["insights"][0]["fix_sql"].as_str().unwrap().contains("customer_id"));
        assert!(plan_value(view, insights, granted).to_string().contains("CANARY_CATALOG"));
        assert!(node_label(&wire.root, granted).contains("CANARY_INDEX"));

        let mut invalid = insights.clone();
        let mut sql = culprit_model::AdviceSql::builder();
        sql.schema_object("", culprit_model::AdviceIdentifierQuote::Engine);
        invalid.items[0].fix_sql = Some(sql.build());
        assert!(plan_insights_with(view, &invalid, stats, |_| None).is_err());
        assert!(project_insights(&mut invalid, stats).is_err());
    }

    #[test]
    fn captured_plan_share_is_stable_at_the_mcp_rounding_boundary() {
        let children: Vec<_> = [59.95, 0.1, 0.2, 39.75]
            .into_iter()
            .enumerate()
            .map(|(index, ms)| {
                json!({
                    "Node Type": "Seq Scan", "Relation Name": format!("part_{index}"), "Alias": format!("part_{index}"),
                    "Plan Width": 8, "Plan Rows": 10000, "Total Cost": 100,
                    "Actual Total Time": ms, "Actual Rows": 10000, "Actual Loops": 1
                })
            })
            .collect();
        let native = json!([{
            "Execution Time": 100,
            "Plan": {
                "Node Type": "Append", "Plan Width": 8, "Plan Rows": 40000, "Total Cost": 401,
                "Actual Total Time": 100, "Actual Rows": 40000, "Actual Loops": 1, "Plans": children
            }
        }]);

        let roster = culprit_portable_roster::builtin_roster();
        let plan = culprit_workspace::plan_io::read(&native.to_string(), &roster).unwrap();
        let expected =
            json!({"hottest": "Seq Scan part_0", "hottest_cost_pct": 60.0, "kind": "actual", "warnings": []});
        let view = PlanView::resolve(&plan, &roster).unwrap();
        for _ in 0..256 {
            assert_eq!(
                plan_summary_in(view, test_policy(roster.require(&view.id()).unwrap(), AgentAccess::Query)),
                expected
            );
        }
    }

    #[test]
    fn cloud_view_masks_resource_summary_episodes_and_notes_on_stats() {
        use culprit_model::cloud::{CloudProvider, CloudSignals, ThrottleEpisode, ThrottleKind};
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let signals = CloudSignals {
            provider: CloudProvider::Aws,
            service: "Amazon RDS for PostgreSQL".into(),
            resource: "prod-billing-canary.cluster-xyz.us-east-1.rds.amazonaws.com".into(),
            tier: Some("db.r6g.large (secret-tier)".into()),
            start: "2026-10-11T10:00:00Z".into(),
            end: "2026-10-11T12:00:00Z".into(),
            period_seconds: 300,
            series: vec![],
            episodes: vec![ThrottleEpisode {
                kind: ThrottleKind::CpuCredits,
                start: "2026-10-11T11:00:00Z".into(),
                end: "2026-10-11T11:30:00Z".into(),
                metric: "CPUCreditBalance".into(),
                worst: 0.0,
                title: "CPU credits ran out on prod-billing-canary".into(),
                said: "CPU credits".into(),
                detail: "Host prod-billing-canary was throttled".into(),
                ongoing: false,
                status: culprit_model::resources::SignalStatus::Bad,
            }],
            summary: "prod-billing-canary ran out of CPU credits".into(),
            notes: vec!["Read from prod-billing-canary".into()],
            fetched_at: "2026-10-11T12:00:00Z".into(),
        };
        let masker = IdentityMasker::unstamped();
        let granted = cloud(&signals, test_policy(engine, AgentAccess::Query), &masker);
        assert_eq!(granted["resource"], signals.resource);
        assert_eq!(granted["summary"], signals.summary);
        let stats = cloud(&signals, test_policy(engine, AgentAccess::Stats), &masker);
        assert!(!stats.to_string().contains("prod-billing-canary"), "cloud leaked resource on Stats: {stats}");
        assert!(!stats.to_string().contains("secret-tier"), "cloud leaked tier on Stats: {stats}");
        assert_eq!(stats["resource"], culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(stats["summary"], "…");
        assert_eq!(stats["notes"], json!(["…"]));
        assert_eq!(stats["episodes"][0]["title"], "…");
        assert_eq!(stats["episodes"][0]["detail"], "…");
    }
}

#[cfg(test)]
mod table_full_text_tests;
#[cfg(test)]
mod table_temporal_tests;

#[cfg(test)]
mod index_configuration_tests;
