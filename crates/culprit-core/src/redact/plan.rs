//! Plan tree, `PlanFacts`, `PlanNodeFacts`, and native plan format (Showplan XML, EXPLAIN JSON, text) redaction.

use crate::SqlSyntax;
use crate::model::{Engine, Properties};
use crate::plan::{Plan, PlanNode};

use super::sql::{redact_prose, redact_sql, redact_strings, strip_database, strip_parts};

/// Units a plan writes after a measured number: MySQL's `data_read_per_join` ("106M", "1G"), sizes ("8kB", "4MB"),
/// times ("0.5ms") and shares ("10%").
const MEASUREMENT_UNITS: &[&str] = &[
    "K", "M", "G", "T", "P", "E", "B", "KB", "kB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "TiB", "ms", "us", "s", "%",
];

/// A value that is a measurement (cost, rows, a size, a flag), not text that could hold data. A whole value that is a
/// number with a unit is the plan's own figure: a literal from the statement is never only that.
pub(super) fn is_measurement(value: &str) -> bool {
    let v = value.trim();
    let unit_at = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(unit_at);
    v.parse::<f64>().is_ok()
        || (number.parse::<f64>().is_ok() && MEASUREMENT_UNITS.contains(&unit.trim_start()))
        || matches!(v.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no")
}

fn redact_props(props: &Properties, engine: Engine) -> Properties {
    props
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                if is_measurement(v) {
                    v.clone()
                } else {
                    let value = redact_sql(v, engine);
                    if engine.sql_syntax() == SqlSyntax::Mssql { strip_database(&value) } else { value }
                },
            )
        })
        .collect()
}

fn redact_plan_expression(text: &str, engine: Engine) -> String {
    let mut prefix = "__culprit_plan_reference_".to_string();
    while text.contains(&prefix) {
        prefix.push('_');
    }
    let mut mapped = String::with_capacity(text.len());
    let mut rest = text;
    let mut refs = Vec::new();
    while let Some(at) = rest.find("SubPlan ") {
        let start = at + "SubPlan ".len();
        let digits = rest[start..].chars().take_while(char::is_ascii_digit).count();
        mapped.push_str(&rest[..at]);
        if digits == 0 || rest[..at].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            mapped.push_str("SubPlan ");
            rest = &rest[start..];
            continue;
        }
        let original = &rest[at..start + digits];
        let token = format!("{prefix}{}END", refs.len());
        mapped.push_str(&token);
        refs.push((token, original.to_string()));
        rest = &rest[start + digits..];
    }
    mapped.push_str(rest);
    let mut masked = redact_sql(&mapped, engine);
    for (token, original) in refs {
        masked = masked.replace(&token, &original);
    }
    masked
}

fn redact_plan_text(text: &str, engine: Engine) -> String {
    let redacted = if engine.sql_syntax() == SqlSyntax::Postgres {
        redact_plan_expression(text, engine)
    } else {
        redact_sql(text, engine)
    };
    if engine.sql_syntax() == SqlSyntax::Mssql { strip_database(&redacted) } else { redacted }
}

/// The plan with literal values replaced in its statement, predicates and text properties. The original plan text
/// (`raw`) is dropped; use [`redact_native`] for that.
pub fn redact_plan(plan: &Plan) -> Plan {
    fn node(n: &PlanNode, engine: Engine) -> PlanNode {
        let facts = {
            let mut f = n.facts.clone();
            f.selectivity_guess = f.selectivity_guess.as_deref().map(|v| redact_prose(v, engine));
            f.partition_pruning = f.partition_pruning.as_deref().map(|v| redact_prose(v, engine));
            f.join_filter = f.join_filter.as_deref().map(|v| redact_plan_text(v, engine));
            f.storage = f.storage.as_deref().map(|v| redact_strings(v, engine));
            f.join_buffer = f.join_buffer.as_deref().map(|v| redact_strings(v, engine));
            f.join_buffer_join_type = f.join_buffer_join_type.as_deref().map(|v| redact_strings(v, engine));
            f.index_method = f.index_method.as_deref().map(|v| redact_strings(v, engine));
            f.aggregate_strategy = f.aggregate_strategy.as_deref().map(|v| redact_strings(v, engine));
            f.conditions = f.conditions.iter().map(|v| redact_plan_text(v, engine)).collect();
            f.columns_without_statistics =
                f.columns_without_statistics.iter().map(|v| redact_plan_text(v, engine)).collect();
            f.used_key_parts = f.used_key_parts.iter().map(|v| redact_plan_text(v, engine)).collect();
            f.output_columns =
                f.output_columns.as_ref().map(|values| values.iter().map(|v| redact_plan_text(v, engine)).collect());
            f.user_functions = f
                .user_functions
                .iter()
                .map(|v| {
                    let value = redact_plan_text(v, engine);
                    if engine.sql_syntax() == SqlSyntax::Mssql { strip_parts(&value, 2) } else { value }
                })
                .collect();
            for c in &mut f.conversions {
                c.expression = redact_plan_text(&c.expression, engine);
                if let crate::PlanConversionIssue::Other(v) = &mut c.issue {
                    *v = redact_strings(v, engine);
                }
            }
            if let Some(crate::PlanParentRelationship::Other(v)) = &mut f.parent_relationship {
                *v = redact_strings(v, engine);
            }
            for mode in [&mut f.actual_execution_mode, &mut f.estimated_execution_mode].into_iter().flatten() {
                if let crate::PlanExecutionMode::Other(v) = mode {
                    *v = redact_strings(v, engine);
                }
            }
            f
        };
        PlanNode {
            facts,
            runtime: n.runtime.as_ref().map(|runtime| {
                let mut runtime = runtime.clone();
                runtime.page_server_io = runtime.page_server_io.filter(|io| io.is_valid());
                runtime
            }),
            detail: n.detail.as_deref().map(|d| redact_plan_text(d, engine)),
            seek_predicate: n.seek_predicate.as_deref().map(|p| redact_plan_text(p, engine)),
            predicate: n.predicate.as_deref().map(|p| redact_plan_text(p, engine)),
            props: n
                .props
                .iter()
                .map(|(k, v)| (k.clone(), if is_measurement(v) { v.clone() } else { redact_plan_text(v, engine) }))
                .collect(),
            children: n.children.iter().map(|c| node(c, engine)).collect(),
            ..n.clone()
        }
    }
    let mut redacted = Plan {
        view: None,
        statement: plan.statement.as_deref().map(|s| redact_sql(s, plan.engine)),
        root: node(&plan.root, plan.engine),
        props: redact_props(&plan.props, plan.engine),
        raw: None,
        insights: None,
        ..plan.clone()
    };
    {
        let f = &mut redacted.facts;
        // Cache handles and current query references are private lookup proof, not shareable plan measurements.
        // Clearing this optional proof preserves the typed measurements without fabricating native tokens.
        f.retained = None;
        f.flavor = f.flavor.as_deref().map(|v| redact_strings(v, plan.engine));
        f.server_version = f.server_version.as_deref().map(|v| redact_strings(v, plan.engine));
        f.memory_grant_warning = f.memory_grant_warning.as_deref().map(|v| redact_strings(v, plan.engine));
        f.compiled_parameters = f.compiled_parameters.as_deref().map(|v| redact_plan_text(v, plan.engine));
        if let Some(context) = &mut f.parameter_context {
            redact_parameter_context(context, plan.engine);
        }
        for c in &mut f.conversions {
            c.expression = redact_plan_text(&c.expression, plan.engine);
            if let crate::PlanConversionIssue::Other(v) = &mut c.issue {
                *v = redact_strings(v, plan.engine);
            }
        }
        f.generic_plan_reason = f.generic_plan_reason.as_deref().map(|v| redact_prose(v, plan.engine));
        f.cost_basis = f.cost_basis.as_deref().map(|v| redact_prose(v, plan.engine));
        f.parallelism_blocker = f.parallelism_blocker.as_deref().map(|v| redact_strings(v, plan.engine));
        f.optimization_early_abort = f.optimization_early_abort.as_deref().map(|v| redact_strings(v, plan.engine));
        f.statistics_maintenance = f.statistics_maintenance.as_deref().map(|v| redact_plan_text(v, plan.engine));
        f.last_run_at = f.last_run_at.as_deref().map(|v| redact_strings(v, plan.engine));
        f.virtual_indexes = f.virtual_indexes.iter().map(|v| redact_strings(v, plan.engine)).collect();
    }
    redacted.render_recorded_messages();
    redacted
}

/// Redact safe native parameter metadata without re-evaluating or retaining its original literal values.
pub fn redact_parameter_context(context: &mut crate::plan_facts::PlanParameterContext, engine: Engine) {
    for parameter in &mut context.parameters {
        let name = parameter
            .name
            .as_deref()
            .map(|name| redact_plan_text(name, engine))
            .filter(|name| crate::plan_facts::parameter_name_is_valid(name));
        if name.is_none() || name != parameter.name {
            parameter.comparison = crate::plan_facts::PlanParameterComparison::Unavailable;
            parameter.integer_values_equal = None;
        }
        parameter.name = name;
        let original_type = parameter.data_type.take();
        let data_type = original_type
            .as_deref()
            .and_then(|data_type| {
                if engine.sql_syntax() == SqlSyntax::Mssql {
                    super::mssql::parameter_types::redact(data_type)
                } else {
                    Some(redact_plan_text(data_type, engine))
                }
            })
            .filter(|data_type| crate::plan_facts::parameter_type_is_valid(data_type));
        if data_type != original_type {
            parameter.integer_values_equal = None;
        }
        parameter.data_type = data_type;
    }
    context.uses =
        std::mem::take(&mut context.uses).into_iter().filter(|usage| context.parameter(usage).is_some()).collect();
}

/// The plan's original text (a .sqlplan, EXPLAIN JSON or text) with literal values redacted, keeping its format so it
/// opens in the engine's own tools.
pub fn redact_native(raw: &str, engine: Engine) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        return if engine.sql_syntax() == SqlSyntax::Mssql {
            super::mssql::showplan::redact_showplan(raw)
        } else {
            super::mssql::showplan::redaction_failed()
        };
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut value) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        redact_json(&mut value, engine);
        return serde_json::to_string_pretty(&value).unwrap_or_default();
    }
    raw.lines().map(|line| redact_text_line(line, engine)).collect::<Vec<_>>().join("\n")
}

fn redact_json(value: &mut serde_json::Value, engine: Engine) {
    match value {
        serde_json::Value::String(s) if !is_measurement(s) => *s = redact_sql(s, engine),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| redact_json(v, engine)),
        serde_json::Value::Object(map) => map.values_mut().for_each(|v| redact_json(v, engine)),
        _ => {}
    }
}

/// Postgres text EXPLAIN and MySQL tree output: what comes before the `(cost=…)`/`(actual …)` figures, and `Key: value`
/// detail lines, may hold literals; the figures are measurements and stay.
fn redact_text_line(line: &str, engine: Engine) -> String {
    let figures = ["(cost=", "(actual ", "(never executed)", "(rows="].iter().filter_map(|m| line.find(m)).min();
    if let Some(at) = figures {
        return format!("{}{}", redact_sql(&line[..at], engine), &line[at..]);
    }
    let body = line.trim_start();
    if let Some((key, value)) = body.split_once(": ")
        && !key.is_empty()
        && key.chars().all(|c| c.is_alphanumeric() || c == ' ' || c == '-' || c == '/')
    {
        const MEASURES: &[&str] = &[
            "Buffers",
            "Planning",
            "Planning Time",
            "Execution Time",
            "Workers Planned",
            "Workers Launched",
            "Sort Method",
            "Heap Blocks",
            "Batches",
            "Memory Usage",
            "I/O Timings",
            "JIT",
            "Functions",
            "Options",
            "Timing",
            "Rows Removed by Filter",
            "Rows Removed by Index Recheck",
            "Rows Removed by Join Filter",
            "Heap Fetches",
            "Peak Memory Usage",
            "Disk Usage",
            "Cache Hits",
            "Cache Misses",
            "Cache Evictions",
            "Hits",
            "Misses",
            "Evictions",
        ];
        if MEASURES.iter().any(|m| m.eq_ignore_ascii_case(key.trim())) {
            return line.to_string();
        }
        let indent = &line[..line.len() - body.len()];
        return format!("{indent}{key}: {}", redact_sql(value, engine));
    }
    redact_strings(line, engine)
}

pub use super::mssql::showplan::is_showplan_xml_document;
#[cfg(test)]
pub(crate) use super::mssql::showplan::{test_xml_attribute, test_xml_element_text};
