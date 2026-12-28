//! The JSON of the records that the command line and MCP both print.
//!
//! A row is the published record itself, with fields left out. Nothing here can give a field another name or work its
//! value out again, so a number means the same to a script, to an agent and in the app.

use super::disclosed::Disclosed;
use culprit_checks::query_ranking::QueryOrder;
use culprit_core::analysis::plan_presentation::PlanInput;
use culprit_core::{BlockNode, Finding, LiveState, QueryProgress, QueryStat, Report, ResolvedReport};
use culprit_model::Roster;
use culprit_model::deadlock::DeadlockReport;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::error::Result;
use culprit_model::plan::actual::ActualSummary;
use culprit_model::plan::{PlanInsights, PlanWarning};
use culprit_model::without_secrets;
use culprit_plans::view::{StepShare, hottest_step_in};
use culprit_portable_roster::{BuiltinPlan, PlanView};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::ops::Deref;

/// How far along a running statement is. Its plan is left out, because each door draws it in its own way.
pub fn progress(progress: &QueryProgress) -> Result<Value> {
    let mut record = value(progress)?;
    if let Value::Object(fields) = &mut record {
        fields.remove("plan");
    }
    Ok(record)
}

/// What a reader needs of a session to follow it: not what identifies it to the database, nor what may be done to it.
/// `sql_context` says whether the SQL still runs. `code` is there when the server named no current statement. With
/// neither of the two, `sql_unavailable` says why.
const SESSION: &[&str] = &[
    "id",
    "state",
    "user",
    "host",
    "application",
    "wait",
    "wait_ms",
    "blocked_by",
    "blocking_status",
    "elapsed_ms",
    "transaction_ms",
    "sql",
    "sql_context",
    "code.phase",
    "code.content",
    "sql_unavailable",
    "maintenance",
];
const CHAIN: &[&str] = &[
    "head",
    "head_kind",
    "head_ms",
    "transaction_ms",
    "waiters",
    "longest_wait_ms",
    "status",
    "wait_type",
    "headline",
    "advice",
    // The tree has the sessions already.
    "case.status",
    "case.headline",
    "case.confidence",
];

/// Something that sessions wait for because there isn't enough of it. The headline of the case names who has it.
const SHORTAGE: &[&str] = &[
    "waited_for",
    "headline",
    "waiters",
    "longest_wait_ms",
    "status",
    "advice",
    "notes",
    "case.status",
    "case.headline",
    "case.confidence",
];

/// The sessions running now, the blocked ones first and then the longest running, of which `limit` are listed. How many
/// wait is counted by the record that saw them, so it doesn't depend on who is in the list.
pub fn live(live: &LiveState, limit: usize) -> Result<Value> {
    let mut sessions: Vec<_> = live.sessions.iter().collect();
    sessions.sort_by(|a, b| {
        b.blocked_by
            .is_some()
            .cmp(&a.blocked_by.is_some())
            .then(b.elapsed_ms.unwrap_or(0.0).total_cmp(&a.elapsed_ms.unwrap_or(0.0)))
    });
    let rows = |rows: Vec<Result<Value>>, fields: &[&str]| {
        rows.into_iter().map(|row| Ok(Value::Object(keep(row?, fields)))).collect::<Result<Vec<_>>>()
    };
    let mut record = json!({
        "taken_at": live.taken_at,
        "waiting": live.waiting(),
        "incomplete": live.blocking_incomplete(),
        "notes": live.all_notes().collect::<Vec<_>>(),
        "sessions_total": live.sessions.len(),
        "shortages": rows(live.finished.shortages.iter().map(value).collect(), SHORTAGE)?,
        "sessions": rows(sessions.into_iter().take(limit).map(value).collect(), SESSION)?,
        "waits": rows(live.waits.iter().map(value).collect(), &["category", "wait_type", "wait_ms"])?,
    });
    cut(&mut record, "/waits", 10);
    Ok(record)
}

/// Who blocks whom now, and what there isn't enough of for everybody. `incomplete` says that someone may be missing, so no
/// chains then doesn't mean that nobody waits.
pub fn blocking(live: &LiveState) -> Value {
    json!({
        "taken_at": live.taken_at,
        "waiting": live.waiting(),
        "chains": live.blocking.as_ref().map(|blocking| &blocking.chains[..]).unwrap_or_default(),
        "shortages": live.finished.shortages,
        "incomplete": live.blocking_incomplete(),
        "notes": live.all_notes().collect::<Vec<_>>(),
    })
}

/// Deadlocks as `policy` lets a reader see them.
pub fn deadlocks(report: &DeadlockReport, policy: SqlDisclosure) -> Result<Value> {
    let mut shown = report.clone();
    super::disclosure::deadlocks(&mut shown, policy);
    culprit_model::present_json_value(&shown, policy.advice_presentation())
}

/// [`blocking`] with what a reader needs to follow each session.
pub fn blocking_listed(live: &LiveState) -> Result<Value> {
    let mut answer = blocking(live);
    let chains = live.blocking.iter().flat_map(|blocking| &blocking.chains);
    let chains = chains.map(|chain| {
        let mut kept = keep(value(chain)?, CHAIN);
        kept.insert("tree".into(), node(&chain.tree)?);
        Ok(Value::Object(kept))
    });
    answer["chains"] = Value::Array(chains.collect::<Result<_>>()?);
    Ok(answer)
}

fn node(node: &BlockNode) -> Result<Value> {
    let context = node.context.as_ref().map(value).transpose()?.map(|session| keep(session, SESSION));
    let mut record = json!({
        "session": node.session,
        "waits_for": node.waits_for,
        "context": context,
        "children": node.children.iter().map(self::node).collect::<Result<Vec<_>>>()?,
    });
    if let Some(transaction) = &node.transaction {
        record["transaction"] = json!(transaction);
    }
    Ok(record)
}

/// A measured signal, without the messages that translate it.
const SIGNAL: &[&str] = &["key", "label", "value", "unit", "scope", "healthy", "status", "measurement_scope", "limit"];

/// A live sample of the waits.
pub fn wait_sample(sample: &super::waits::wire::PublishedSample) -> Result<Value> {
    let mut record = value(sample)?;
    keep_in_rows(&mut record, "/signals", SIGNAL);
    explain_in_words(&mut record, "/signals");
    Ok(record)
}

/// Cuts the longest lists of a saved scan's waits, with what a reader needs of each row.
pub fn list_waits(record: &mut Value) {
    const CLASS: &[&str] =
        &["key", "label", "wait_ms", "share", "top_wait", "meaning", "detail", "queries", "attribution"];
    const FILE: &[&str] = &["name", "kind", "database", "scope", "context", "reads", "read_ms", "writes", "write_ms"];
    const SAMPLED: &[&str] = &["key", "label", "observations", "weighted_observations", "share", "events", "queries"];
    keep_in_rows(record, "/waits/categories", CLASS);
    keep_in_rows(record, "/waits/activity/categories", SAMPLED);
    cut(record, "/waits/activity/categories", 12);
    for list in ["/waits/categories", "/waits/activity/categories"] {
        for class in record.pointer_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
            cut(class, "/queries", 5);
            cut(class, "/events", 8);
        }
    }
    if let Some(Value::Object(pressure)) = record.get_mut("pressure") {
        let unlisted: u64 = pressure
            .get("unlisted_files")
            .and_then(Value::as_array)
            .map_or(0, |others| others.iter().filter_map(|others| others["files"].as_u64()).sum());
        let listed = pressure.get("files").and_then(Value::as_array).map_or(0, Vec::len);
        *pressure =
            keep(Value::Object(std::mem::take(pressure)), &["signals", "files", "replicas", "oldest_transaction"]);
        if unlisted > 0 {
            pressure.insert("files_total".into(), json!(listed as u64 + unlisted));
        }
    }
    keep_in_rows(record, "/pressure/signals", SIGNAL);
    keep_in_rows(record, "/pressure/files", FILE);
    cut(record, "/pressure/files", 12);
}

/// Prints what healthy looks like as the sentence itself, without the recipe that translates it.
pub(super) fn explain_in_words(record: &mut Value, signals: &str) {
    for signal in record.pointer_mut(signals).and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(sentence) = signal.pointer_mut("/healthy/text").map(Value::take) {
            signal["healthy"] = sentence;
        }
    }
}

/// Keeps `fields` of every row of a list.
fn keep_in_rows(record: &mut Value, list: &str, fields: &[&str]) {
    for row in record.pointer_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
        *row = Value::Object(keep(row.take(), fields));
    }
}

/// Keeps the first `limit` rows of a list. If that leaves rows out, `<list>_total` beside the list says how many there
/// were, so that nobody takes a short list for the whole one. A result whose `truncated` says whether it has all its rows
/// then says that it hasn't.
pub fn cut(record: &mut Value, list: &str, limit: usize) {
    let Some((holder, name)) = list.rsplit_once('/') else { return };
    let Some(Value::Object(holder)) = record.pointer_mut(holder) else { return };
    let Some(rows) = holder.get_mut(name).and_then(Value::as_array_mut) else { return };
    let total = rows.len();
    rows.truncate(limit);
    if total > limit {
        // A list that was already cut keeps the number of rows it had at first.
        holder.entry(format!("{name}_total")).or_insert_with(|| json!(total));
        if let Some(truncated) = holder.get_mut("truncated").filter(|_| name == "rows") {
            *truncated = json!(true);
        }
    }
}

/// A table's size, and with `writes` also what was written to it.
pub fn table(table: &culprit_core::TableStat, writes: bool) -> Result<Value> {
    const TABLE: &[&str] = &["schema", "name", "rows", "total_bytes", "has_primary_key"];
    const WRITES: &[&str] = &["inserts", "updates", "deletes", "partition_of"];
    let fields = if writes { [TABLE, WRITES].concat() } else { TABLE.to_vec() };
    Ok(Value::Object(keep(value(&table.base)?, &fields)))
}

pub fn column(column: &culprit_model::catalog::ColumnInfo) -> Result<Value> {
    Ok(Value::Object(keep(value(column)?, &["name", "data_type", "nullable", "default", "generated"])))
}

/// An index of the table that was asked for.
pub fn index(index: &culprit_core::IndexStat) -> Result<Value> {
    const INDEX: &[&str] = &[
        "name",
        "kind",
        "columns",
        "include",
        "filter",
        "is_unique",
        "is_primary_key",
        "is_disabled",
        "size_bytes",
        "reads",
        "writes",
        "last_read",
    ];
    Ok(Value::Object(keep(value(&index.base)?, INDEX)))
}

pub fn foreign_key(key: &culprit_model::catalog::ForeignKey) -> Result<Value> {
    value(key)
}

/// What changed between two periods, without each side's totals.
pub fn changes(changes: &culprit_core::Changes) -> Result<Value> {
    const CHANGES: &[&str] = &[
        "connection",
        "source",
        "population",
        "recent",
        "baseline",
        "baseline_coverage",
        "summary",
        "min_executions",
        "threshold",
        "periods_from_scans",
        "notes",
        "unchanged",
        "queries",
        "events",
    ];
    const QUERY: &[&str] = &[
        "query_id",
        "status",
        "headline",
        "ratio",
        "impact_ms",
        "recent_share",
        "baseline.executions",
        "baseline.mean_ms",
        "baseline.total_ms",
        "recent.executions",
        "recent.mean_ms",
        "recent.total_ms",
        "plan_switch",
        "reason",
        "context",
        "text",
    ];
    let mut record = keep(value(changes)?, CHANGES);
    for query in record["queries"].as_array_mut().into_iter().flatten() {
        *query = Value::Object(keep(query.take(), QUERY));
    }
    let mut record = Value::Object(record);
    keep_in_rows(&mut record, "/events", EVENT);
    Ok(record)
}

/// What happened at one moment, in sentences without the recipes that translate them.
const EVENT: &[&str] = &[
    "id",
    "kind",
    "source",
    "action",
    "at",
    "after",
    "until",
    "title.text",
    "detail.text",
    "table",
    "object",
    "minor",
    "by",
];

/// What happened around a connection.
pub fn events(log: &crate::EventLog) -> Result<Value> {
    let mut record = value(log)?;
    keep_in_rows(&mut record, "/events", EVENT);
    Ok(record)
}

/// What the cloud measured of the server, with each series as its mean, its worst and its latest value.
pub fn cloud(signals: &culprit_model::cloud::CloudSignals) -> Result<Value> {
    const SERIES: &[&str] = &["metric", "label", "unit", "floor", "limit", "limit_label"];
    let mut record = value(signals)?;
    let series = signals.series.iter().filter_map(|series| Some((series, series.summary_stats()?)));
    record["series"] = series
        .map(|(series, stats)| {
            let mut kept = keep(value(series)?, SERIES);
            for (name, number) in [("mean", stats.mean), ("worst", stats.worst), ("latest", stats.latest)] {
                kept.insert(name.into(), json!(number));
            }
            Ok(Value::Object(kept))
        })
        .collect::<Result<_>>()?;
    Ok(record)
}

/// A plan as `policy` lets its reader see it, with what was found in it and, if it ran, its headline numbers.
pub fn plan(view: PlanView<'_>, found: &PlanInsights, policy: SqlDisclosure) -> Result<Value> {
    let policy = policy.for_owner(view.policy());
    let shown = match policy.allows_original() {
        true => Cow::Borrowed(view.wire()),
        false => Cow::Owned(culprit_core::analysis::plan_presentation::redact_plan_in(view)?),
    };
    let mut found = found.clone();
    culprit_model::disclosure::project_insights(&mut found, policy)?;
    let presentation = policy.advice_presentation();
    let mut record = culprit_model::present_json_value(&shown, presentation)?;
    record["raw"] = Value::Null;
    record["insights"] = culprit_model::present_json_value(&found, presentation)?;
    if let Some(summary) = actual(view) {
        record["actual"] = value(summary)?;
    }
    Ok(record)
}

/// The headline numbers of a plan that ran.
pub fn actual(view: PlanView<'_>) -> Option<ActualSummary> {
    let mut summary = culprit_model::actual::actual_summary_in(view)?;
    for trigger in &mut summary.triggers {
        trigger.name = without_secrets(&trigger.name).into_owned();
        trigger.relation = trigger.relation.as_deref().map(|name| without_secrets(name).into_owned());
    }
    Some(summary)
}

/// A [`plan`] for a reader who gets its steps as text.
pub fn plan_listed(plan: Value) -> Value {
    const PLAN: &[&str] =
        &["engine", "kind", "total_cost", "warnings", "index_hints", "facts.virtual_indexes", "insights", "actual"];
    const ACTUAL: &[&str] = &[
        "elapsed_ms",
        "cpu_ms",
        "udf_elapsed_ms",
        "udf_cpu_ms",
        "logical_reads",
        "physical_reads",
        "rows",
        "memory_granted_kb",
        "memory_used_kb",
        "spilled",
        "slowest_node",
        "slowest_ms",
        "worst_estimate_node",
        "worst_estimate",
        "last_run_at",
    ];
    let mut record = keep(plan, PLAN);
    if let Some(actual) = record.get_mut("actual") {
        *actual = Value::Object(keep(actual.take(), ACTUAL));
    }
    // Only a plan with indexes that don't exist has anything to say here.
    record.retain(|_, field| *field != json!({}));
    let mut record = Value::Object(record);
    keep_in_rows(&mut record, "/insights/items", &["rule", "severity", "nodes", "title"]);
    record
}

/// What was found in a [`plan`], with the fixes.
pub fn plan_insights(plan: Value) -> Value {
    const INSIGHT: &[&str] = &["rule", "severity", "nodes", "title", "detail", "fix", "fix_sql", "verify"];
    let mut record = Value::Object(keep(plan, &["engine", "kind", "insights"]));
    keep_in_rows(&mut record, "/insights/items", INSIGHT);
    record
}

/// How much of a statement a row holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryDetail {
    /// Enough to choose one from a list.
    Listed,
    /// Everything but its plan's steps, its waits and the identities only Culprit uses.
    Whole,
}

impl QueryDetail {
    const fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Listed => LISTED,
            Self::Whole => WHOLE,
        }
    }

    /// The names of a row's fields.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.fields().iter().filter_map(|field| field.split('.').next())
    }
}

const LISTED: &[&str] = &["id", "text", "object_name", "variant_family", "cost", "executions", "max_time_ms"];
const WHOLE: &[&str] = &[
    "id",
    "text",
    "parameters",
    "object_name",
    "variant_family",
    "cost",
    "executions",
    "total_time_ms",
    "max_time_ms",
    "stddev_time_ms",
    "cpu_time_ms",
    "rows",
    "rows_affected",
    "logical_reads",
    "physical_reads",
    "first_seen",
    "last_seen",
    "spread",
    "costs",
    "trend",
    "plan.kind",
    "plan.warnings",
    "plan_id",
    "plans",
    "hottest_operator",
];

/// The step a statement's plan spends the most on, with its share of the plan.
#[derive(Serialize)]
struct HottestOperator<'a> {
    id: u32,
    op: &'a str,
    object: Option<&'a str>,
    index: Option<&'a str>,
    predicate: Option<&'a str>,
    warnings: &'a [PlanWarning],
    cost_share: Option<f64>,
    time_share: Option<f64>,
}

/// A report as its reader may see it, so a record can't be read from the saved one by mistake.
pub type Published<'a> = Disclosed<SharedReport<'a>>;

pub struct SharedReport<'a> {
    report: Cow<'a, Report>,
    roster: &'a Roster,
    policy: SqlDisclosure,
}

impl SharedReport<'_> {
    /// Apply the same effective grant to native projections as to the portable fields.
    pub fn policy(&self) -> SqlDisclosure {
        self.policy
    }
}

impl Deref for SharedReport<'_> {
    type Target = Report;

    fn deref(&self) -> &Report {
        &self.report
    }
}

/// The report as `policy` lets a reader see it ([`super::disclosure::policy_for`]): the saved one, or the masked one a
/// shared report holds.
pub fn published<'a>(report: &'a ResolvedReport<'_>, policy: SqlDisclosure) -> Result<Published<'a>> {
    Disclosed::under(super::disclosure::policy_for(report, policy), |policy| {
        let shared = match policy.allows_original() {
            true => Cow::Borrowed(report.wire()),
            false => Cow::Owned(super::disclosure::report(report)?),
        };
        Ok(SharedReport { report: shared, roster: report.snapshot().roster(), policy })
    })
}

/// Which scan an answer is about.
pub fn scan(report: &Published<'_>) -> Result<Value> {
    const FIELDS: &[&str] = &[
        "connection",
        "environment",
        "taken_at",
        "server.engine",
        "server.product",
        "server.version",
        "server.database",
    ];
    let snapshot = &report.snapshot;
    let mut record = json!({
        "connection": snapshot.connection,
        "environment": snapshot.environment,
        "taken_at": snapshot.taken_at,
        "server": snapshot.server,
    });
    record = Value::Object(keep(record, FIELDS));
    record["headline"] = json!(report.summary.headline);
    // What is missing from the scan belongs to its head: without it an empty list reads like good news.
    let closed: Vec<_> = snapshot.closed.iter().map(|closed| closed.message().render()).collect();
    if !closed.is_empty() {
        record["closed"] = json!(closed);
    }
    Ok(record)
}

/// How much of a finding a row holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingDetail {
    /// Enough to choose one from a list.
    Listed,
    /// What there is to do about it. Its [`brief`] says the rest in words.
    Whole,
}

/// One finding of a published report.
pub fn finding(report: &Published<'_>, finding: &Finding, detail: FindingDetail) -> Result<Value> {
    const LISTED: &[&str] =
        &["id", "severity", "confidence", "category", "title", "impact.label", "impact.db_time_share", "inactive"];
    const WHOLE: &[&str] = &["actionability", "queries", "fix", "facts.case"];
    let record = culprit_model::present_json_value(finding, report.policy.advice_presentation())?;
    let fields = match detail {
        FindingDetail::Listed => LISTED.to_vec(),
        FindingDetail::Whole => [LISTED, WHOLE].concat(),
    };
    Ok(Value::Object(keep(record, &fields)))
}

/// A finding in one document, for a person or their coding agent: the evidence, the statements, the fix and how to verify
/// it. `finding` is one of this report's own, so a masked report gives a masked brief.
pub fn brief(report: &Published<'_>, finding: &Finding) -> Result<String> {
    let admitted = crate::resolve_report(&report.report, report.roster)?;
    culprit_model::with_presentation(report.policy.advice_presentation(), || {
        culprit_core::analysis::agent_brief_in(&admitted, finding)
    })
}

/// The heaviest statements of a published report, with the period they were counted over. `queries_total` says how many
/// the scan has when these are only some of them. A scan without statements says why in `no_workload`.
pub fn top_queries(report: &Published<'_>, by: QueryOrder, limit: usize, detail: QueryDetail) -> Result<Value> {
    let ranked = report.snapshot.workload.as_ref().map(|workload| by.ranked(workload, usize::MAX));
    let queries = ranked.unwrap_or_default();
    let rows = queries.into_iter().map(|entry| query(report, entry, detail)).collect::<Result<Vec<_>>>()?;
    let mut answer = json!({ "workload": workload(report), "queries": rows });
    cut(&mut answer, "/queries", limit);
    if report.snapshot.workload.is_none() {
        answer["no_workload"] = json!(report.summary.no_workload);
    }
    Ok(answer)
}

/// What the statements of a published report were counted over.
pub fn workload(report: &Published<'_>) -> Value {
    json!(report.snapshot.workload.as_ref().map(|workload| json!({
        "source": workload.source,
        "windowed": workload.windowed,
        "log": workload.log,
        "window_start": workload.window_start,
        "window_end": workload.window_end,
        "window_hours": workload.window_hours,
        "query_count": workload.query_count,
    })))
}

/// One statement of a published report, with what it costs and its hottest step.
pub fn query(report: &Published<'_>, query: &QueryStat, detail: QueryDetail) -> Result<Value> {
    let mut record = value(query)?;
    let position = report.snapshot.queries().iter().position(|entry| std::ptr::eq(entry, query));
    let assessed = report.summary.workload_assessment.as_ref().zip(position);
    record["cost"] = json!(assessed.map(|(assessment, at)| &assessment.statements[at].cost));
    if detail == QueryDetail::Whole {
        record["hottest_operator"] = hottest_operator(query.plan.as_ref(), report.roster)?;
    }
    Ok(Value::Object(keep(record, detail.fields())))
}

fn hottest_operator(plan: Option<&BuiltinPlan>, roster: &Roster) -> Result<Value> {
    let Some(plan) = plan else { return Ok(Value::Null) };
    let input = PlanInput::from_view(PlanView::resolve(plan, roster)?);
    let Some((node, share)) = hottest_step_in(input.portable()) else { return Ok(Value::Null) };
    let (cost_share, time_share) = match share {
        StepShare::EstimatedCost(cost) => (Some(cost), None),
        StepShare::MeasuredTime { share, .. } => (input.step_share(node), Some(share)),
    };
    value(HottestOperator {
        id: node.id,
        op: &node.op,
        object: node.object.as_deref(),
        index: node.index.as_deref(),
        predicate: node.predicate.as_deref(),
        warnings: &node.warnings,
        cost_share,
        time_share,
    })
}

fn value(record: impl Serialize) -> Result<Value> {
    serde_json::to_value(record).map_err(|_| culprit_model::error_detail::DeliveryProblem::Integrity.error())
}

/// The named fields of a record. `plan.kind` keeps one field of a record inside it. A field that the record leaves out,
/// because it has no value, isn't there either.
fn keep(record: Value, fields: &[&str]) -> Map<String, Value> {
    let Value::Object(mut record) = record else { return Map::new() };
    let mut kept = Map::new();
    for field in fields {
        let Some((outer, inner)) = field.split_once('.') else {
            kept.extend(record.remove_entry(*field));
            continue;
        };
        match record.get_mut(outer) {
            Some(Value::Object(from)) => {
                let into = kept.entry(outer).or_insert_with(|| Value::Object(Map::new()));
                into.as_object_mut().expect("a record").extend(from.remove_entry(inner));
            }
            Some(empty) => {
                kept.insert(outer.into(), empty.take());
            }
            None => {}
        }
    }
    kept
}

/// The fields that hold a statement.
const STATEMENTS: [&str; 3] = ["text", "sql", "statement"];

/// The one way an agent's answer is shorter than the record: a statement is cut to `text_chars`, and a number keeps
/// three decimals, or three digits when it is below one.
pub fn shorten(record: &mut Value, policy: SqlDisclosure, text_chars: usize) {
    match record {
        Value::Object(fields) => {
            for (name, value) in fields {
                match value {
                    Value::String(text) if STATEMENTS.contains(&name.as_str()) => {
                        *text = super::statement::bounded_template(text, policy, text_chars);
                    }
                    value => shorten(value, policy, text_chars),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| shorten(item, policy, text_chars)),
        Value::Number(number) => {
            if let Some(exact) = number.as_f64().filter(|_| number.is_f64()) {
                *record = fewer_digits(exact);
            }
        }
        Value::Null | Value::Bool(_) | Value::String(_) => {}
    }
}

fn fewer_digits(exact: f64) -> Value {
    let decimals = if exact == 0.0 || exact.abs() >= 1.0 { 3 } else { 2 - exact.abs().log10().floor() as i32 };
    let scale = 10f64.powi(decimals.min(300));
    let short = (exact * scale).round() / scale;
    if short.fract() == 0.0 && short.abs() < 9e15 { json!(short as i64) } else { json!(short) }
}

#[cfg(test)]
mod tests {
    use super::{QueryDetail, QueryOrder, SqlDisclosure, cut, fewer_digits, hottest_operator};
    use serde_json::{Value, json};

    #[test]
    fn query_access_to_one_engine_never_publishes_the_saved_report_of_another() {
        let report = serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.report.json")).unwrap();
        let admitted = crate::fixture_admission::admit_report(&report);
        let shown = |engine: culprit_model::Engine| {
            let policy = crate::presentation::waits::wire::granted_policy_for(engine);
            json!(super::published(&admitted, policy).unwrap().report.snapshot)
        };
        let saved = json!(report.snapshot);
        for engine in admitted.snapshot().roster().engines() {
            assert_eq!(
                shown(engine) == saved,
                engine.id() == report.snapshot.server.engine,
                "{}",
                engine.id().as_str()
            );
        }
    }

    #[test]
    fn query_access_publishes_an_ordinary_report_whole_and_one_with_another_engines_plan_masked() {
        const DEMOS: [&str; 7] = [
            include_str!("../../../../fixtures/mssql-demo.report.json"),
            include_str!("../../../../fixtures/pg-demo.report.json"),
            include_str!("../../../../fixtures/timescale-demo.report.json"),
            include_str!("../../../../fixtures/yugabyte-demo.report.json"),
            include_str!("../../../../fixtures/mysql-demo.report.json"),
            include_str!("../../../../fixtures/mariadb-demo.report.json"),
            include_str!("../../../../fixtures/sqlite-demo.report.json"),
        ];
        let reports = DEMOS.map(|demo| serde_json::from_str::<culprit_core::Report>(demo).unwrap());
        let step = |report: &culprit_core::Report| {
            let admitted = crate::fixture_admission::admit_report(report);
            let policy = crate::presentation::waits::wire::granted_policy_for(admitted.snapshot().engine());
            let published = super::published(&admitted, policy).unwrap();
            let whole = json!(&**published) == json!(report);
            let query = &published.snapshot.queries()[0];
            let row = super::query(&published, query, super::QueryDetail::Whole).unwrap();
            (whole, row["hottest_operator"]["predicate"].clone())
        };
        let mut original_steps = 0;
        for report in &reports {
            let mut report = report.clone();
            let engine = report.snapshot.server.engine.clone();
            let queries = &mut report.snapshot.workload.as_mut().unwrap().queries;
            queries[0].plan = queries.iter().find_map(|query| query.plan.clone());
            let mut private = |plan: &culprit_portable_roster::BuiltinPlan| {
                let mut plan = plan.clone();
                plan.edit_portable(|plan| {
                    mark(&mut plan.root);
                    Ok(())
                })
                .unwrap();
                report.snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
                step(&report)
            };
            let own = reports.iter().filter(|other| other.snapshot.server.engine == engine);
            for plan in own.flat_map(|other| other.snapshot.queries()).filter_map(|query| query.plan.as_ref()) {
                let (whole, predicate) = private(plan);
                assert!(whole, "{}", engine.as_str());
                original_steps += usize::from(predicate == PRIVATE);
            }
            let foreign = reports.iter().filter(|other| other.snapshot.server.engine != engine);
            for plan in foreign.filter_map(|other| other.snapshot.queries().iter().find_map(|q| q.plan.as_ref())) {
                let (whole, predicate) = private(plan);
                assert!(!whole, "{} with a plan of {}", engine.as_str(), plan.engine.as_str());
                assert!(!predicate.to_string().contains("private"), "{} {predicate}", plan.engine.as_str());
            }
        }
        assert!(original_steps > 0, "no plan shows its hottest step");
    }

    const PRIVATE: &str = "token = 'private'";

    fn mark(step: &mut culprit_model::plan::PlanNode) {
        step.predicate = Some(PRIVATE.into());
        step.children.iter_mut().for_each(mark);
    }

    #[test]
    fn a_list_says_how_many_rows_it_had_only_when_some_are_left_out() {
        let mut record = json!({ "tables": [1, 2, 3], "pressure": { "files": [1, 2, 3], "signals": [1, 2] } });
        for list in ["/tables", "/pressure/files", "/pressure/signals", "/pressure/replicas"] {
            cut(&mut record, list, 2);
        }
        let pressure = json!({ "files": [1, 2], "files_total": 3, "signals": [1, 2] });
        assert_eq!(record, json!({ "tables": [1, 2], "tables_total": 3, "pressure": pressure }));
    }

    #[test]
    fn the_files_of_a_scan_say_how_many_were_read_also_when_the_scan_does_not_list_them() {
        let total = |listed: usize, unlisted: Value| {
            let mut record = json!({ "pressure": { "files": vec![json!({ "name": "data" }); listed] } });
            if !unlisted.is_null() {
                record["pressure"]["unlisted_files"] = unlisted;
            }
            super::list_waits(&mut record);
            assert!(record["pressure"].get("unlisted_files").is_none());
            assert_eq!(record["pressure"]["files"].as_array().unwrap().len(), listed.min(12));
            record["pressure"].get("files_total").and_then(Value::as_u64)
        };
        assert_eq!(total(12, Value::Null), None);
        assert_eq!(total(24, Value::Null), Some(24));
        assert_eq!(total(24, json!([{ "files": 2 }, { "files": 5 }])), Some(31));
    }

    #[test]
    fn the_heaviest_statements_say_how_many_the_scan_has_when_they_are_not_all() {
        let report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let admitted = crate::fixture_admission::admit_report(&report);
        let engine = admitted.snapshot().engine();
        let published = super::published(&admitted, SqlDisclosure::redacted(engine)).unwrap();
        let all = report.snapshot.queries().len();
        let top = |limit| super::top_queries(&published, QueryOrder::Time, limit, QueryDetail::Listed).unwrap();

        let some = top(2);
        assert_eq!((some["queries"].as_array().unwrap().len(), &some["queries_total"]), (2, &json!(all)));
        let every = top(all);
        assert_eq!((every["queries"].as_array().unwrap().len(), every.get("queries_total")), (all, None));
        assert_eq!(some["queries"].as_array().unwrap()[..], every["queries"].as_array().unwrap()[..2]);
    }

    #[test]
    fn who_waits_is_counted_once_for_every_session_whether_it_is_listed_or_not() {
        let session = |id: usize, blocked_by: Option<&str>| {
            json!({ "id": id.to_string(), "state": "running", "elapsed_ms": 1000 * id, "blocked_by": blocked_by,
                    "waiting_on_lock": blocked_by.is_some(), "sql": "SELECT 1" })
        };
        let mut sessions: Vec<_> = (1..60).map(|id| session(id, None)).collect();
        sessions.push(session(60, Some("59")));
        let mut live: culprit_core::LiveState = serde_json::from_value(
            json!({ "taken_at": "2026-01-01T12:00:00Z", "sessions": sessions, "session_actions": [], "waits": [], "notes": [] }),
        )
        .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec();
        live.blocking = culprit_core::blocking::analyze_in(owner, &live.sessions, &[], &[]);

        let listed = super::live(&live, 1).unwrap();
        let sessions = listed["sessions"].as_array().unwrap();
        assert_eq!((sessions.len(), &sessions[0]["id"], &sessions[0]["blocked_by"]), (1, &json!("60"), &json!("59")));
        assert_eq!(listed["sessions_total"], 60);
        let blocking = super::blocking_listed(&live).unwrap();
        for answer in [&listed, &super::live(&live, 0).unwrap(), &blocking, &super::blocking(&live)] {
            assert_eq!((&answer["waiting"], &answer["incomplete"]), (&json!(1), &json!(false)));
        }

        // The short list keeps the chain's own names and values, and the desktop receives the whole chain.
        let whole = json!(live.blocking.as_ref().unwrap().chains[0]);
        let short = &blocking["chains"][0];
        for (name, value) in short.as_object().unwrap().iter().filter(|(name, _)| *name != "tree") {
            assert_eq!(*value, whole[name], "{name}");
        }
        let waiter = &short["tree"]["children"][0]["context"];
        assert_eq!(waiter["sql"], "SELECT 1");
        only_leaves_out(waiter, &whole["tree"]["children"][0]["context"], "waiter");
    }

    #[test]
    fn a_field_without_a_value_is_written_as_in_its_record() {
        use culprit_model::{NativeIdentity, plan::DefinitionPayload};
        use culprit_protocol::activity::{CodeContent, CodeIdentity, CodePhase, RequestCode};
        let mut live: culprit_core::LiveState = serde_json::from_value(json!({
            "taken_at": "2026-01-01T12:00:00Z", "session_actions": [], "waits": [], "notes": [],
            "sessions": [
                { "id": "10", "state": "running", "sql": "SELECT 1" },
                { "id": "20", "state": "running", "blocked_by": "10", "blocking_status": "only-candidate", "waiting_on_lock": true },
            ],
        }))
        .unwrap();
        live.sessions[1].code = Some(RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("02AB")),
            content: CodeContent::Batch { text: DefinitionPayload::from_redacted_text("SELECT 2".into()) },
            phase: CodePhase::Compiling,
        });
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec();
        live.blocking = culprit_core::blocking::analyze_in(owner, &live.sessions, &[], &[]);

        let listed = super::live(&live, 2).unwrap()["sessions"].clone();
        let tree = super::blocking_listed(&live).unwrap()["chains"][0]["tree"].clone();
        for (waiter, head) in [(&listed[0], &listed[1]), (&tree["children"][0]["context"], &tree["context"])] {
            only_leaves_out(waiter, &json!(live.sessions[1]), "waiter");
            only_leaves_out(head, &json!(live.sessions[0]), "head");
            assert_eq!((head.get("code"), head.get("blocked_by")), (None, Some(&Value::Null)));
            assert_eq!(waiter["blocking_status"], "only-candidate");
            assert_eq!((&waiter["code"]["phase"], waiter["code"].get("identity")), (&json!("compiling"), None));
        }
        let query = super::keep(json!({ "id": "1", "plan": null }), &["id", "plan.kind", "text.words"]);
        assert_eq!(Value::Object(query), json!({ "id": "1", "plan": null }));
    }

    #[test]
    fn a_shared_copy_names_the_transaction_that_no_session_holds_and_the_lock_others_want() {
        use culprit_protocol::activity::{ActivityWaitOwner, LockWait, TransactionWaitOwner};
        let mut live: culprit_core::LiveState = serde_json::from_value(json!({
            "taken_at": "2026-01-01T12:00:00Z", "session_actions": [], "waits": [], "notes": [],
            "sessions": [{ "id": "10", "state": "active", "blocked_by": "0", "waiting_on_lock": true }],
        }))
        .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let lock = LockWait { session: "10".into(), object: Some("shop.orders".into()), ..Default::default() };
        let prepared = ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared };
        live.blocking = culprit_core::blocking::analyze_in(engine.spec(), &live.sessions, &[lock], &[prepared]);
        crate::presentation::disclosure::live(&mut live, SqlDisclosure::redacted(engine));

        let tree = &super::blocking_listed(&live).unwrap()["chains"][0]["tree"];
        assert_eq!(tree["transaction"], "Prepared transaction");
        let waiter = &tree["children"][0];
        assert_eq!((&waiter["session"], waiter.get("transaction")), (&json!("10"), None));
        assert_eq!(waiter["waits_for"], "a lock on shop.orders");
    }

    /// Whatever an answer leaves out, what it holds is in the record under the same name.
    fn only_leaves_out(answer: &Value, record: &Value, path: &str) {
        match (answer, record) {
            (Value::Object(fields), Value::Object(known)) => {
                for (name, value) in fields {
                    let known = known.get(name).unwrap_or_else(|| panic!("{path}.{name} is no field of the record"));
                    only_leaves_out(value, known, &format!("{path}.{name}"));
                }
            }
            (Value::Array(items), Value::Array(known)) => {
                assert_eq!(items.len(), known.len(), "{path}");
                items.iter().zip(known).for_each(|(item, known)| only_leaves_out(item, known, path));
            }
            _ => assert_eq!(answer, record, "{path}"),
        }
    }

    #[test]
    fn the_changes_between_two_periods_keep_the_names_and_values_of_their_record() {
        let samples = include_str!("../../../../fixtures/changes.sample.json");
        let samples: std::collections::BTreeMap<String, culprit_core::Changes> = serde_json::from_str(samples).unwrap();
        for (demo, changes) in &samples {
            let answer = super::changes(changes).unwrap();
            only_leaves_out(&answer, &json!(changes), demo);
            assert_eq!(
                answer["queries"][0]["recent"]["mean_ms"],
                json!(changes.queries[0].recent.as_ref().unwrap().mean_ms)
            );
        }
    }

    #[test]
    fn a_cloud_series_says_its_mean_its_worst_and_its_latest_value() {
        use culprit_model::cloud::{CloudPoint, CloudProvider, CloudSeries, CloudSignals, CloudUnit};
        let point = |value| CloudPoint { at: "2026-10-11T10:00:00Z".into(), value };
        let points = vec![point(4.0), point(2.0), point(3.0)];
        let signals = CloudSignals {
            provider: CloudProvider::Aws,
            service: "Amazon RDS for PostgreSQL".into(),
            resource: "shop".into(),
            tier: None,
            start: "2026-10-11T10:00:00Z".into(),
            end: "2026-10-11T12:00:00Z".into(),
            period_seconds: 300,
            series: vec![
                CloudSeries::new("CPUCreditBalance", "Credits", CloudUnit::Credits, points.clone()).floor(),
                CloudSeries::new("CPUUtilization", "CPU", CloudUnit::Percent, points),
                CloudSeries::new("ReadIOPS", "Reads", CloudUnit::Iops, vec![]),
            ],
            episodes: vec![],
            summary: String::new(),
            notes: vec![],
            fetched_at: "2026-10-11T12:00:00Z".into(),
        };
        let answer = super::cloud(&signals).unwrap();
        let said: Vec<_> = answer["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|series| [&series["metric"], &series["floor"], &series["mean"], &series["worst"], &series["latest"]])
            .collect();
        assert_eq!(
            json!(said),
            json!([["CPUCreditBalance", true, 3.0, 2.0, 3.0], ["CPUUtilization", false, 3.0, 4.0, 3.0]]),
            "a series without a point has nothing to say"
        );
    }

    #[test]
    fn an_agent_reads_when_a_plan_ran_and_the_time_in_its_functions() {
        let roster = culprit_portable_roster::builtin_roster();
        let ran = r#"{"Plan":{"Node Type":"Seq Scan","Total Cost":12.5,"Actual Rows":3,"Actual Loops":1}}"#;
        let mut plan = crate::plan_io::read(ran, &roster).unwrap();
        let facts = plan.facts_mut();
        (facts.udf_elapsed_ms, facts.udf_cpu_ms) = (Some(450.0), Some(500.0));
        facts.last_run_at = Some(culprit_model::UtcInstant::parse("2020-01-01T08:01:00Z").unwrap());
        let view = culprit_portable_roster::PlanView::resolve(&plan, &roster).unwrap();
        let listed = super::plan_listed(json!({ "actual": super::actual(view).unwrap() }));
        let shown = ["last_run_at", "udf_elapsed_ms", "udf_cpu_ms"].map(|fact| listed["actual"][fact].clone());
        assert_eq!(shown, [json!("2020-01-01T08:01:00Z"), json!(450.0), json!(500.0)]);
    }

    #[test]
    fn a_step_the_plan_puts_no_cost_on_is_not_the_hottest() {
        // MySQL costs the scan and not the filesort above it: the scan isn't "100%" of the work, nor the hottest step.
        let text = include_str!("../../../../fixtures/mysql-demo.json");
        let snapshot: culprit_core::SnapshotDraft = serde_json::from_str(text).unwrap();
        let plan = snapshot.workload.as_ref().and_then(|w| w.query("19bd4ff468839ea3")?.plan.clone()).unwrap();
        assert!(hottest_operator(Some(&plan), &culprit_portable_roster::builtin_roster()).unwrap().is_null());
    }

    #[test]
    fn the_hottest_step_keeps_its_own_name_and_the_same_share_every_time() {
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
        let plan = crate::plan_io::read(&native.to_string(), &roster).unwrap();
        for _ in 0..256 {
            let mut hottest = hottest_operator(Some(&plan), &roster).unwrap();
            super::shorten(
                &mut hottest,
                culprit_model::disclosure::SqlDisclosure::redacted(roster.require(&plan.engine).unwrap()),
                0,
            );
            assert_eq!((&hottest["op"], &hottest["object"]), (&json!("Seq Scan"), &json!("part_0")));
            assert_eq!(hottest["time_share"], json!(0.6));
        }
    }

    #[test]
    fn a_shorter_number_keeps_its_unit_and_its_size() {
        for (exact, short) in [
            (0.0, json!(0)),
            (1200.0, json!(1200)),
            (1234567.891234, json!(1234567.891)),
            (0.673971621, json!(0.674)),
            (0.000412345, json!(0.000412)),
            (-0.98765, json!(-0.988)),
        ] {
            assert_eq!(fewer_digits(exact), short, "{exact}");
        }
    }
}
