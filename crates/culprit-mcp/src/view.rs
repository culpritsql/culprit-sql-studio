//! Compact, agent-shaped JSON for reports, plans, sessions and result sets. Long database text is clipped so a single
//! tool result never floods the agent's context.

use std::borrow::Cow;
use std::collections::BTreeMap;

use culprit_core::engines::PlanView;
use culprit_core::{
    BlockNode, Category, Changes, Error, Finding, LiveState, Plan, PlanNode, QueryStat, Report, Result, ResultSet,
    Session, Severity, Workload, dialect::GrammarProfile, format, redact::redact_sql_for_grammar,
};
use culprit_workspace::AgentAccess;
use serde_json::{Value, json};

use crate::tools::TopBy;
mod columnstore;
mod table_catalog;
mod type_schema;

const TEXT_SHORT: usize = 300;
const TEXT_FULL: usize = 8_000;
const CELL: usize = 1_000;

/// Collapse whitespace and cut to `max` characters.
fn clip(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let mut cut: String = flat.chars().take(max).collect();
    cut.push('…');
    cut
}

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
        "hours": round(w.measurement_hours(), 1),
        "cumulative_since_stats_reset": !w.is_windowed(),
        "application_log": w.log,
        "start": w.window_start,
        "end": w.window_end,
    })
}

fn scan_header(report: &Report) -> Value {
    let s = &report.snapshot;
    json!({
        "connection": s.connection,
        "engine": s.server.engine,
        "environment": s.environment,
        "server": format!("{} {}", s.server.product, s.server.version),
        "database": s.server.database,
        "scanned_at": s.taken_at,
        "window": s.workload.as_ref().map(window),
        "headline": report.summary.headline,
    })
}

pub fn next_tool_in(key: culprit_core::TileKey, profile: &culprit_core::Profile) -> Option<&'static str> {
    use culprit_core::TileKey;
    let abilities = profile.abilities();
    if !abilities.sessions
        && matches!(
            key,
            TileKey::DbTime
                | TileKey::Waits
                | TileKey::Health
                | TileKey::Now
                | TileKey::Deadlocks
                | TileKey::Storage
                | TileKey::Connections
                | TileKey::Replication
        )
    {
        return None;
    }
    if key == TileKey::Deadlocks && !abilities.deadlocks {
        return None;
    }
    Some(match key {
        TileKey::DbTime => "what_changed",
        TileKey::Findings => "findings",
        TileKey::TopQueries => "top_queries",
        TileKey::Waits | TileKey::Health => "waits",
        TileKey::Now => "blocking",
        TileKey::Deadlocks => "deadlocks",
        TileKey::Indexes => "index_advice",
        TileKey::Plans => "plan_insights",
        TileKey::Statistics => "scan",
        TileKey::Storage | TileKey::Connections | TileKey::Replication => "waits",
        TileKey::Failures => "findings",
    })
}

pub fn findings(report: &Report, category: Option<Category>, min: Severity, limit: usize) -> Value {
    let matching: Vec<&Finding> =
        report.findings.iter().filter(|f| category.is_none_or(|c| f.category == c) && f.severity >= min).collect();
    let shown: Vec<Value> = matching
        .iter()
        .take(limit)
        .map(|f| {
            json!({
                "id": f.id,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "title": f.title,
                "impact": f.impact.label,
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
        "scan": scan_header(report),
        "total": matching.len(),
        "findings": shown,
        "locked_checks": (!locked.is_empty()).then_some(locked),
    })
}

pub fn lint_sql(report: &Report, findings: &[Finding]) -> Value {
    let shown: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "title": f.title,
                "summary": f.summary,
                "impact": f.impact.label,
                "fix": f.fix.as_ref().map(|x| json!({
                    "summary": x.summary,
                    "sql": x.sql,
                    "cost": x.cost,
                })),
                "fix_sql": f.fix.as_ref().and_then(|x| x.sql.as_deref()),
                "verify": f.verify,
            })
        })
        .collect();
    json!({
        "connection": report.snapshot.connection,
        "engine": report.snapshot.server.engine,
        "database": report.snapshot.server.database,
        "total": findings.len(),
        "findings": shown,
    })
}

pub fn finding_in(report: &culprit_core::ResolvedReport<'_>, f: &Finding) -> Result<Value> {
    Ok(json!({
        "id": f.id,
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "category": f.category,
        "query_ids": f.queries.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(),
        "fix_sql": f.fix.as_ref().and_then(|x| x.sql.as_deref()),
        "brief": culprit_workspace::agent_brief_in(report, f)?,
    }))
}

fn query_row(w: &Workload, q: &QueryStat) -> Value {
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
        "window_hours": round(w.measurement_hours(), 2),
        "measured_over": scans.map(|s| s.phrase()),
        "totals": cost.totals,
        "avg_ms": round(cost.mean_ms, 3),
        "max_ms": q.max_time_ms.map(|v| round(v, 3)),
        "cpu_ms_per_run": q.cpu_time_ms.filter(|_| q.executions > 0.0).map(|c| round(c / q.executions, 3)),
        "rows_per_run": q.rows_per_execution().map(|v| round(v, 1)),
        "reads_per_run": q.reads_per_execution().map(|v| round(v, 1)),
        "variant_family": q.variant_family,
        "plans": q.plans.len().max(usize::from(q.plan.is_some())),
        "object": q.object_name,
        "text": clip(&q.text, TEXT_SHORT),
    })
}

pub fn top_queries(report: &Report, by: TopBy, limit: usize) -> Value {
    let Some(w) = report.snapshot.workload.as_ref() else {
        let note = report.summary.no_workload.clone().unwrap_or_else(|| "This scan has no query history.".into());
        return json!({ "scan": scan_header(report), "queries": [], "note": note });
    };
    let key = |q: &QueryStat| match by {
        // Its share as every surface states it: over Culprit's scans where they measured it.
        TopBy::Time => w.statement_share(q),
        TopBy::Cpu => q.cpu_time_ms.unwrap_or(0.0),
        TopBy::Reads => q.logical_reads.unwrap_or(0.0),
        TopBy::Executions => q.executions,
    };
    let mut queries: Vec<&QueryStat> = w.queries.iter().collect();
    queries.sort_by(|a, b| key(b).total_cmp(&key(a)));
    json!({
        "scan": scan_header(report),
        "queries": queries.into_iter().take(limit).map(|q| query_row(w, q)).collect::<Vec<_>>(),
    })
}

fn query_sql<'a>(text: &'a str, grammar: &GrammarProfile, access: AgentAccess) -> Cow<'a, str> {
    match access {
        AgentAccess::Query => Cow::Borrowed(text),
        AgentAccess::Stats | AgentAccess::Off => Cow::Owned(redact_sql_for_grammar(text, grammar)),
    }
}

pub(super) fn no_query_history() -> Error {
    Error::not_found(culprit_core::t!("mcp.error.no_query_history"))
}

pub(super) fn missing_query(id: &str) -> Error {
    Error::not_found(culprit_core::t!("mcp.error.no_query", id = id))
        .with_hint(culprit_core::t!("mcp.error.no_query_hint"))
}

fn select_query<'a>(report: &'a Report, id: &str) -> Result<(&'a Workload, &'a QueryStat)> {
    let workload = report.snapshot.workload.as_ref().ok_or_else(no_query_history)?;
    let query = workload.query(id).ok_or_else(|| missing_query(id))?;
    Ok((workload, query))
}

pub fn query_in(report: &Report, id: &str, access: AgentAccess, roster: &culprit_core::Roster) -> Result<Value> {
    query_with(
        report,
        id,
        access,
        || Ok(culprit_workspace::resolve_report(report, roster)?.snapshot().engine().grammar()),
        |plan| Ok(plan_summary_in(PlanView::resolve(plan, roster)?)),
    )
}

fn query_with(
    report: &Report,
    id: &str,
    access: AgentAccess,
    grammar: impl FnOnce() -> Result<&'static GrammarProfile>,
    summarize: impl FnOnce(&Plan) -> Result<Value>,
) -> Result<Value> {
    let (w, q) = select_query(report, id)?;
    let mut row = query_row(w, q);
    let grammar = grammar()?;
    row["text"] = json!(clip(&query_sql(&q.text, grammar, access), TEXT_FULL));
    row["parameters"] = json!(q.parameters.as_deref().map(|sql| query_sql(sql, grammar, access)));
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
                "compiled_for": p.compiled.as_deref().filter(|_| access == AgentAccess::Query),
                "last_seen": p.last_seen,
                "forced": p.is_forced,
            }))
            .collect::<Vec<_>>()
    );
    let summary = q.plan.as_ref().map(summarize).transpose()?;
    row["captured_plan"] = json!(summary);
    row["findings"] = json!(
        report
            .findings
            .iter()
            .filter(|f| f.queries.iter().any(|r| r.id == id))
            .map(|f| json!({ "id": f.id, "title": f.title, "severity": f.severity }))
            .collect::<Vec<_>>()
    );
    Ok(json!({ "scan": scan_header(report), "query": row }))
}

fn plan_summary_in(view: PlanView<'_>) -> Value {
    plan_summary_with(
        view.wire(),
        culprit_plans::view::hottest_step_in(culprit_checks::plan_presentation::PlanInput::from_view(view).portable()),
    )
}

fn plan_summary_with(plan: &Plan, hot: Option<(&PlanNode, culprit_plans::view::StepShare)>) -> Value {
    json!({
        "kind": plan.kind,
        "hottest": hot.map(|(node, _)| node_label(node)),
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

fn node_label(node: &PlanNode) -> String {
    let mut label = node.op.clone();
    if let Some(object) = &node.object {
        label.push(' ');
        label.push_str(object);
    }
    if let Some(index) = &node.index {
        label.push_str(&format!(" ({index})"));
    }
    label
}

fn plan_tree_in(view: PlanView<'_>) -> String {
    culprit_plans::format_plan_tree_in(culprit_checks::plan_presentation::PlanInput::from_view(view).portable())
}

pub fn plan_insights_in(view: PlanView<'_>) -> culprit_core::Result<Value> {
    let admitted = culprit_checks::plan_presentation::insight_set_in(view)?;
    Ok(plan_insights_with(view, admitted.insights(), |insight| admitted.stated_share(insight)))
}

pub fn prepared_plan_insights(plan: &culprit_workspace::PreparedPlan) -> Value {
    plan_insights_with(plan.view(), plan.insights(), |insight| plan.stated_share(insight))
}

fn plan_insights_with(
    view: PlanView<'_>,
    found: &culprit_core::PlanInsights,
    stated_share: impl Fn(&culprit_core::PlanInsight) -> Option<f64>,
) -> Value {
    let plan = view.wire();
    json!({
        "engine": plan.engine,
        "kind": plan.kind,
        "insights": found.items.iter().map(|i| json!({
            "rule": i.rule,
            "severity": i.severity,
            // The share of the plan's work where the plan states one (`insights::stated_share`): null where the rule
            // ranks by its own weight, the plan has no costs or is cheap, or the step's cost rests on a guess.
            "impact": stated_share(i).map(|s| round(s, 3)),
            "operators": i.nodes,
            "title": i.title,
            "detail": i.detail,
            "fix": i.fix,
            "fix_sql": i.fix_sql,
            "verify": i.verify,
        })).collect::<Vec<_>>(),
        "note": found.note,
        "tree": plan_tree_in(view),
    })
}

pub fn plan_in(view: PlanView<'_>) -> culprit_core::Result<Value> {
    let admitted = culprit_checks::plan_presentation::insight_set_in(view)?;
    Ok(plan_with_insights(view, admitted.insights()))
}

pub fn prepared_plan(plan: &culprit_workspace::PreparedPlan) -> Value {
    let found = plan.insights();
    let mut value = plan_with_insights(plan.view(), found);
    if let Some(note) = plan.acquisition_note() {
        value["note"] = json!(note);
    }
    value
}

fn plan_with_insights(view: PlanView<'_>, found: &culprit_core::PlanInsights) -> Value {
    let plan = view.wire();
    let mut value = plan_value(view, found);
    if let Some(summary) = culprit_core::actual::actual_summary_in(view) {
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
            "shares": if culprit_core::self_times(plan).is_some() { "share of the time" } else { "share of the estimated cost" },
            "last_ran": plan.facts().last_run_at,
        });
    }
    value
}

pub fn progress_in(
    progress: &culprit_core::QueryProgress,
    plan: Option<PlanView<'_>>,
    grammar: &GrammarProfile,
    access: AgentAccess,
) -> Value {
    let tree = plan.map(plan_tree_in);
    let label =
        |id: u32| progress.plan.as_ref().and_then(|p| p.nodes().into_iter().find(|n| n.id == id).map(node_label));
    json!({
        "session": progress.session,
        "running": progress.running,
        "state": progress.state,
        "wait": progress.wait,
        "elapsed_ms": progress.elapsed_ms,
        "cpu_ms": progress.cpu_ms,
        "logical_reads": progress.logical_reads,
        "page_server_reads": progress.page_server_reads,
        "page_server_reads_report": progress.page_server_reads_report.as_deref().map(request_page_server_reads),
        "rows_examined": progress.rows_examined,
        "percent": progress.percent.map(|p| round(p * 100.0, 1)),
        "percent_basis": progress.percent_basis,
        "phase": progress.phase,
        "phase_percent": progress.phase_percent.map(|p| round(p * 100.0, 1)),
        "phase_percent_basis": progress.phase_percent_basis,
        "request_key": progress.request_key,
        "session_context": progress.session_context,
        "current_work": progress.current_work,
        "current_work_report": progress.current_work_report,
        "busiest_operator": progress.hot_node.and_then(label),
        "operators": progress.nodes.iter().map(|n| json!({
            "id": n.node_id,
            "operator": label(n.node_id),
            "state": n.state,
            "rows": n.rows,
            "estimated_rows": round(n.est_rows, 0),
        })).collect::<Vec<_>>(),
        "plan": tree,
        "note": progress.note,
        "statement": progress.statement.as_deref().map(|s| clip(&query_sql(s, grammar, access), 2000)),
    })
}

fn request_page_server_reads(report: &culprit_core::page_server_read_report::PageServerReadExplanation) -> Value {
    json!({
        "availability": report.availability, "title": report.title, "summary": report.summary,
        "metrics": report.metrics.iter().map(|metric|json!({"key":metric.key,"label":metric.label,"text":metric.text})).collect::<Vec<_>>(),
        "limitations": report.limitations, "investigate": report.investigate, "verify": report.verify,
    })
}

fn plan_value(view: PlanView<'_>, found: &culprit_core::PlanInsights) -> Value {
    let plan = view.wire();
    json!({
        "insights": found.items.iter().map(|i| json!({
            "rule": i.rule,
            "severity": i.severity,
            "operators": i.nodes,
            "title": i.title,
        })).collect::<Vec<_>>(),
        "engine": plan.engine,
        "kind": plan.kind,
        "total_cost": round(plan.total_cost, 4),
        "operators": plan.nodes().len(),
        "virtual_indexes": (!plan.facts().virtual_indexes.is_empty()).then(|| plan.facts().virtual_indexes.join(", ")),
        "current_type_schema": type_schema::value(view),
        "warnings": warnings(plan),
        "index_hints": plan.index_hints.iter().map(|h| json!({
            "target": h.target,
            "equality": h.equality,
            "inequality": h.inequality,
            "include": h.include,
            "estimated_improvement_pct": round(h.impact_pct, 1),
        })).collect::<Vec<_>>(),
        "tree": plan_tree_in(view),
    })
}

pub(super) fn redact_live_statements(live: &mut LiveState, grammar: &GrammarProfile) {
    fn redact_session(session: &mut Session, grammar: &GrammarProfile) {
        if let Some(sql) = &mut session.sql {
            *sql = redact_sql_for_grammar(sql, grammar);
        }
    }

    fn redact_node(node: &mut BlockNode, grammar: &GrammarProfile) {
        if let Some(session) = &mut node.context {
            redact_session(session, grammar);
        }
        for child in &mut node.children {
            redact_node(child, grammar);
        }
    }

    for session in &mut live.sessions {
        redact_session(session, grammar);
    }
    if let Some(blocking) = &mut live.blocking {
        for chain in &mut blocking.chains {
            redact_node(&mut chain.tree, grammar);
        }
    }
}

pub fn live(live: &LiveState) -> Value {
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
            "id": s.id,
            "state": s.state,
            "user": s.user,
            "application": s.application,
            "elapsed_ms": s.elapsed_ms.map(|v| round(v, 0)),
            "wait": s.wait,
            "wait_ms": s.wait_ms.map(|v| round(v, 0)),
            "blocked_by": s.blocked_by,
            "blocking_others": blocking.contains(&s.id.as_str()).then_some(true),
            "transaction_ms": s.transaction_ms.map(|v| round(v, 0)),
            "sql": s.sql.as_deref().map(|t| clip(t, TEXT_SHORT)),
        })).collect::<Vec<_>>(),
        "waits": live.waits.iter().take(10).map(|w| json!({ "category": w.category, "type": w.wait_type, "ms": round(w.wait_ms, 0) })).collect::<Vec<_>>(),
    })
}

/// Strip quoting so `[dbo].[Orders]`, `"public"."orders"` and `` `shop`.`orders` `` compare equal.
fn bare(name: &str) -> String {
    name.chars().filter(|c| !matches!(c, '[' | ']' | '"' | '`')).collect::<String>().to_lowercase()
}

pub fn tables(report: &Report) -> Value {
    let s = &report.snapshot;
    let mut indexes: BTreeMap<(String, String), usize> = BTreeMap::new();
    for i in &s.indexes {
        *indexes.entry((bare(&i.schema), bare(&i.table))).or_default() += 1;
    }
    let mut tables: Vec<_> = s.tables.iter().collect();
    tables.sort_by(|a, b| b.total_bytes.unwrap_or(0.0).total_cmp(&a.total_bytes.unwrap_or(0.0)));
    json!({
        "scan": scan_header(report),
        "tables": tables.into_iter().take(300).map(|t| json!({
            "table": format!("{}.{}", t.schema, t.name),
            "rows": t.rows,
            "size": t.total_bytes.map(format::bytes),
            "indexes": indexes.get(&(bare(&t.schema), bare(&t.name))).copied().unwrap_or(0),
            "primary_key": t.has_primary_key,
        })).collect::<Vec<_>>(),
    })
}

pub fn table(report: &Report, wanted: &str) -> Result<Value> {
    let s = &report.snapshot;
    let wanted = bare(wanted);
    let matches: Vec<_> = s
        .tables
        .iter()
        .filter(|t| bare(&format!("{}.{}", t.schema, t.name)) == wanted || bare(&t.name) == wanted)
        .collect();
    let t = match matches.as_slice() {
        [one] => *one,
        [] => {
            return Err(Error::not_found(culprit_core::t!("mcp.error.no_table", wanted = &wanted))
                .with_hint(culprit_core::t!("mcp.error.no_table_hint")));
        }
        many => {
            let names: Vec<String> = many.iter().map(|t| format!("{}.{}", t.schema, t.name)).collect();
            return Err(Error::invalid(culprit_core::t!(
                "mcp.error.ambiguous_table",
                wanted = &wanted,
                tables = names.join(", ")
            )));
        }
    };
    let (schema, name) = (bare(&t.schema), bare(&t.name));
    let mine = |s2: &str, t2: &str| bare(s2) == schema && bare(t2) == name;
    let usage = index_usage(report, &schema, &name);
    let columns: Vec<Value> = {
        let mut cols: Vec<_> = s.columns.iter().filter(|c| mine(&c.schema, &c.table)).collect();
        cols.sort_by_key(|c| c.ordinal);
        cols.into_iter()
            .map(|c| json!({ "name": c.name, "type": c.data_type, "nullable": c.nullable, "default": c.default, "generated": c.generated.then_some(true) }))
            .collect()
    };
    let indexes: Vec<Value> = s
        .indexes
        .iter()
        .filter(|i| mine(&i.schema, &i.table))
        .map(|i| -> Result<Value> {
            let configuration = culprit_workspace::explain_index_configuration(s, i)?
                .as_ref()
                .map(crate::waits_view::index_configuration::value);
            let used_by = usage.get(&bare(&i.name)).cloned().unwrap_or_default();
            Ok(json!({
                "name": i.name,
                "kind": i.kind,
                "persisted_configuration":configuration,
                "columnstore_configuration": columnstore::configuration(s, i),
                "columns": i.columns,
                "include": (!i.include.is_empty()).then_some(&i.include),
                "filter": i.filter,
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
        .map(|st| st.triggers().into_iter().map(|(name, events)| json!({ "name": name, "events": events })).collect())
        .unwrap_or_default();
    let partition_bounds: Vec<&str> = t.storage.as_ref().map(|st| st.partition_bounds()).unwrap_or_default();
    let planned = s.workload.as_ref().map(|w| w.queries.iter().filter(|q| q.plan.is_some()).count()).unwrap_or(0);
    let mut out = json!({
        "scan": scan_header(report),
        "table": format!("{}.{}", t.schema, t.name),
        "rows": t.rows,
        "size": t.total_bytes.map(format::bytes),
        "writes": json!({ "inserts": t.inserts, "updates": t.updates, "deletes": t.deletes }),
        "columns": columns,
        "indexes": indexes,
        "foreign_keys": foreign_keys,
        "note": culprit_core::t!("mcp.table.captured_plans_note", planned = planned.to_string()),
    });
    if let Some(configuration) = table_catalog::configuration(s, t) {
        out["storage_configuration"] = configuration;
    }
    if let Some(enrollment) = table_catalog::change_data_capture(s, t) {
        out["change_data_capture"] = enrollment;
    }
    if let Some(configuration) = culprit_workspace::explain_heap_configuration(s, t)? {
        out["heap_configuration"] = crate::waits_view::index_configuration::value(&configuration);
    }
    if let Some(temporal) = culprit_workspace::explain_table_temporal(s, t)? {
        out["temporal_configuration"] = json!({"fields":temporal.entries[0].fields,"qualification":temporal.qualification,
            "source_state":temporal.source_state,"source_reason":temporal.source_reason,"limitations":temporal.limitations});
    }
    if let Some(full_text) = culprit_workspace::explain_table_full_text(s, t)? {
        let entry = &full_text.entries[0];
        out["full_text"] = json!({"summary":entry.summary,"metrics":entry.metrics,"qualification":entry.qualification,"verify":entry.verify,
            "source_state":full_text.source_state,"source_reason":full_text.source_reason,"limitations":full_text.limitations});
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
        out["partition_bounds"] = json!(partition_bounds);
    }
    Ok(out)
}

/// For each index on the table: which captured query plans read it, and with which operators.
fn index_usage(report: &Report, schema: &str, table: &str) -> BTreeMap<String, Vec<Value>> {
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let Some(w) = report.snapshot.workload.as_ref() else { return out };
    let computed;
    let uses = if report.summary.index_usage.is_empty() {
        computed = culprit_core::snapshot_index_usage(&report.snapshot);
        &computed
    } else {
        &report.summary.index_usage
    };
    let prefix = format!("{}.{}.", bare(schema), bare(table));
    for item in uses {
        let Some(index) = item.key.strip_prefix(&prefix) else { continue };
        let share = w.query(&item.query_id).map(|q| pct(w.statement_share(q))).unwrap_or(0.0);
        out.entry(index.to_string()).or_default().push(json!({
            "query_id": item.query_id,
            "db_time_pct": share,
            "operators": item.ops,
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
pub fn changes(c: &Changes) -> Value {
    let side = |s: &Option<culprit_core::PeriodStats>| {
        s.as_ref().map(|s| {
            json!({
                "runs": s.executions,
                "avg_ms": round(s.mean_ms, 3),
                "total_ms": round(s.total_ms, 1),
            })
        })
    };
    json!({
        "connection": c.connection,
        "source": c.source,
        "population": c.population,
        "recent": c.recent,
        "baseline": c.baseline,
        "baseline_coverage": round(c.baseline_coverage, 2),
        "summary": c.summary,
        "min_runs": c.min_executions,
        "threshold": c.threshold,
        "notes": c.periods_from_scans.iter().chain(&c.notes).collect::<Vec<_>>(),
        "unchanged": c.unchanged,
        "queries": c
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
                "plan_switch": q.plan_switch,
                "reason": q.reason,
                "may_be_explained_by": q.context,
                "text": clip(&q.text, 400),
            }))
            .collect::<Vec<_>>(),
        "events": c.events.iter().map(event).collect::<Vec<_>>(),
    })
}

/// One timeline event, compact: exact `at`, or `after`..`at` when Culprit noticed it between two scans.
fn event(e: &culprit_core::ChangeEvent) -> Value {
    let mut v = json!({
        "id": e.id,
        "kind": e.kind,
        "title": clip(e.title.text(), 300),
        "at": e.at,
        "source": e.source,
    });
    let map = v.as_object_mut().expect("object");
    for (key, value) in
        [("after", &e.after), ("until", &e.until), ("table", &e.table), ("object", &e.object), ("by", &e.by)]
    {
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

pub fn events(log: &culprit_workspace::EventLog) -> Value {
    json!({
        "connection": log.connection,
        "start": log.start,
        "end": log.end,
        "events": log.events.iter().map(event).collect::<Vec<_>>(),
        "notes": log.notes,
    })
}

/// Each metric as average, worst and limit rather than every point; the episodes carry the times.
pub fn cloud(s: &culprit_core::CloudSignals) -> Value {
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
                "label": m.label,
                "unit": m.unit,
                "avg": round(mean, 2),
                if m.floor { "min" } else { "max" }: round(worst, 2),
                "latest": latest,
                "limit": m.limit.map(|l| round(l, 2)),
                "limit_label": m.limit_label,
            })
        })
        .collect();
    json!({
        "provider": s.provider,
        "service": s.service,
        "resource": s.resource,
        "tier": s.tier,
        "start": s.start,
        "end": s.end,
        "period_seconds": s.period_seconds,
        "summary": s.summary,
        "episodes": s.episodes,
        "metrics": metrics,
        "notes": s.notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let missing = missing_query("absent");
        let scoped_missing = query_in(&report, "absent", AgentAccess::Stats, &excluded).unwrap_err();
        assert_eq!((missing.code, missing.message), (scoped_missing.code, scoped_missing.message));
        let error = query_in(&report, id, AgentAccess::Stats, &excluded).unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }

    #[test]
    fn request_page_server_transport_keeps_exact_native_text_and_omits_numeric_placeholders() {
        let mut observed = culprit_core::QueryProgress::unobserved(
            "42",
            culprit_core::engine_ids::MSSQL,
            "2020-01-01T12:00:00Z".into(),
        );
        let roster = culprit_portable_roster::builtin_roster();
        let grammar = roster.require(&observed.engine).unwrap().grammar();
        observed.running = Some(true);
        observed.page_server_reads = Some("9007199254740993".into());
        observed.page_server_reads_report =
            Some(Box::new(culprit_core::page_server_read_report::PageServerReadExplanation {
                availability: culprit_core::telemetry::PageServerReadAvailability::Available,
                title: "Native request evidence".into(),
                summary: "One original request lifetime".into(),
                metrics: vec![culprit_core::Metric::said_text(
                    "view.page_server_reads.request.count",
                    "9007199254740993",
                )],
                limitations: vec!["No statement, storage, time or cache-miss attribution".into()],
                investigate: "Separate native observations".into(),
                verify: "Unknown without request identity".into(),
            }));
        let value = progress_in(&observed, None, grammar, AgentAccess::Query);
        assert_eq!(value["page_server_reads"], "9007199254740993");
        assert_eq!(value["page_server_reads_report"]["metrics"][0]["text"], "9007199254740993");
        assert!(value["page_server_reads_report"]["metrics"][0].get("value").is_none());
        assert!(value["page_server_reads_report"].get("scope").is_none());
        observed.page_server_reads = None;
        observed.page_server_reads_report = None;
        let value = progress_in(&observed, None, grammar, AgentAccess::Query);
        assert!(value["page_server_reads"].is_null() && value["page_server_reads_report"].is_null());
    }

    #[test]
    fn progress_masks_the_statement_for_stats_without_changing_the_observation() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let mut progress = culprit_core::QueryProgress::unobserved("42", engine.id(), "2020-01-01T12:00:00Z".into());
        progress.statement = Some("SELECT 'fixture-value'".into());
        progress.elapsed_ms = Some(42.0);

        let mut query = progress_in(&progress, None, engine.grammar(), AgentAccess::Query);
        let stats = progress_in(&progress, None, engine.grammar(), AgentAccess::Stats);
        assert_eq!(query["statement"], "SELECT 'fixture-value'");
        assert_eq!(stats["statement"], "SELECT '?'");
        assert_eq!(stats["elapsed_ms"], 42.0);
        query["statement"] = stats["statement"].clone();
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
        let recorded = culprit_core::i18n::scope("fr", || {
            culprit_core::ChangeEvent::new(
                culprit_core::EventKind::Restart,
                culprit_core::EventSource::Database,
                "native-instance",
                "2026-11-21T10:00:00Z",
                culprit_core::message!("engine.history.restarted"),
            )
            .detail("native <detail>")
        });
        let value = event(&recorded);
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
        assert_eq!(bare("[dbo].[Orders]"), "dbo.orders");
        assert_eq!(bare("`shop`.`orders`"), "shop.orders");
    }

    #[test]
    fn a_step_the_plan_puts_no_cost_on_gets_no_share() {
        // MySQL costs the scan and not the filesort above it: the scan isn't "100%" of the work, nor the hottest step.
        let text = std::fs::read_to_string(format!("{}/../../fixtures/mysql-demo.json", env!("CARGO_MANIFEST_DIR")))
            .expect("fixture");
        let snapshot: culprit_core::Snapshot = serde_json::from_str(&text).expect("snapshot");
        let plan =
            snapshot.workload.as_ref().and_then(|w| w.query("19bd4ff468839ea3")?.plan.clone()).expect("its plan");
        let view = PlanView::resolve(&plan, &culprit_portable_roster::builtin_roster()).unwrap();
        let tree = plan_tree_in(view);
        assert!(!tree.contains('%'), "{tree}");
        assert!(tree.contains("has no cost of its own in the plan, so no share is given"), "{tree}");
        let summary = plan_summary_in(view);
        assert!(summary["hottest"].is_null() && summary["hottest_cost_pct"].is_null(), "{summary}");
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
            assert_eq!(plan_summary_in(view), expected);
        }
    }
}

#[cfg(test)]
mod table_full_text_tests;
#[cfg(test)]
mod table_temporal_tests;

#[cfg(test)]
mod index_configuration_tests;
