//! The JSON of the records that the command line and MCP both print.
//!
//! A row is the published record itself, with fields left out. Nothing here can give a field another name or work its
//! value out again, so a number means the same to a script, to an agent and in the app.

use culprit_checks::query_ranking::QueryOrder;
use culprit_core::analysis::plan_presentation::PlanInput;
use culprit_core::{QueryProgress, QueryStat, Report, ResolvedReport};
use culprit_model::Roster;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::error::Result;
use culprit_model::plan::PlanWarning;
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

/// A report as a reader may see it. Only [`published`] makes one, so a record can't be read from the saved report by
/// mistake.
pub struct Published<'a> {
    report: Cow<'a, Report>,
    roster: &'a Roster,
}

impl Deref for Published<'_> {
    type Target = Report;

    fn deref(&self) -> &Report {
        &self.report
    }
}

/// The report as `policy` lets a reader see it ([`super::disclosure::policy_for`]): the saved one, or the masked one a
/// shared report holds.
pub fn published<'a>(report: &'a ResolvedReport<'_>, policy: SqlDisclosure) -> Result<Published<'a>> {
    let roster = report.snapshot().roster();
    let report = if super::disclosure::policy_for(report, policy).allows_original() {
        Cow::Borrowed(report.wire())
    } else {
        Cow::Owned(super::disclosure::report(report)?)
    };
    Ok(Published { report, roster })
}

/// The heaviest statements of a published report, with the period they were counted over. A scan without statements says
/// why in `no_workload`.
pub fn top_queries(report: &Published<'_>, by: QueryOrder, limit: usize, detail: QueryDetail) -> Result<Value> {
    let queries = report.snapshot.workload.as_ref().map(|workload| by.ranked(workload, limit)).unwrap_or_default();
    let rows = queries.into_iter().map(|entry| query(report, entry, detail)).collect::<Result<Vec<_>>>()?;
    let mut answer = json!({ "workload": workload(report), "queries": rows });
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

/// The named fields of a record. `plan.kind` keeps one field of a record inside it.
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
            missing => {
                kept.insert(outer.into(), missing.map_or(Value::Null, |value| value.clone()));
            }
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
    use super::{fewer_digits, hottest_operator};
    use serde_json::json;

    #[test]
    fn query_access_to_one_engine_never_publishes_the_saved_report_of_another() {
        let report = serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.report.json")).unwrap();
        let admitted = crate::fixture_admission::admit_report(&report);
        let source = |engine: culprit_model::Engine| {
            let policy = crate::presentation::waits::wire::granted_policy_for(engine);
            super::workload(&super::published(&admitted, policy).unwrap())["source"].clone()
        };
        let saved = json!(report.snapshot.workload.as_ref().unwrap().source);
        for engine in admitted.snapshot().roster().engines() {
            assert_eq!(
                source(engine) == saved,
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
            let whole = json!(&*published) == json!(report);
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
