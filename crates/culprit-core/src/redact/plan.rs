//! Plan tree, `PlanFacts`, `PlanNodeFacts`, and native plan format (Showplan XML, EXPLAIN JSON, text) redaction.

use crate::model::{Engine, Properties};
use crate::plan::{Plan, PlanNode};
use crate::{PlanPolicy, dialect::GrammarProfile, engines::PlanView};

use super::sql::{
    redact_prose_in_mode_for_grammar, redact_sql_for_grammar, redact_strings_for_grammar, strip_database, strip_parts,
};

#[derive(Clone, Copy)]
struct PlanRedaction {
    grammar: &'static GrammarProfile,
    redact_database_qualifiers: bool,
    preserve_subplan_references: bool,
    redact_function_to_two_parts: bool,
    redact_parameter_type_schema: bool,
}

impl From<Engine> for PlanRedaction {
    fn from(engine: Engine) -> Self {
        Self {
            grammar: engine.grammar(),
            redact_database_qualifiers: engine.redact_database_qualifiers(),
            preserve_subplan_references: engine.preserve_subplan_references(),
            redact_function_to_two_parts: engine.redact_function_to_two_parts(),
            redact_parameter_type_schema: engine.redact_parameter_type_schema(),
        }
    }
}

impl From<PlanPolicy> for PlanRedaction {
    fn from(policy: PlanPolicy) -> Self {
        Self {
            grammar: policy.grammar(),
            redact_database_qualifiers: policy.redact_database_qualifiers(),
            preserve_subplan_references: policy.preserve_subplan_references(),
            redact_function_to_two_parts: policy.redact_function_to_two_parts(),
            redact_parameter_type_schema: policy.redact_parameter_type_schema(),
        }
    }
}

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

fn redact_props(props: &Properties, policy: PlanRedaction) -> Properties {
    props
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                if is_measurement(v) {
                    v.clone()
                } else {
                    let value = redact_sql_for_grammar(v, policy.grammar);
                    if policy.redact_database_qualifiers { strip_database(&value) } else { value }
                },
            )
        })
        .collect()
}

fn redact_plan_expression(text: &str, policy: PlanRedaction) -> String {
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
    let mut masked = redact_sql_for_grammar(&mapped, policy.grammar);
    for (token, original) in refs {
        masked = masked.replace(&token, &original);
    }
    masked
}

fn redact_plan_text(text: &str, policy: PlanRedaction) -> String {
    let redacted = if policy.preserve_subplan_references {
        redact_plan_expression(text, policy)
    } else {
        redact_sql_for_grammar(text, policy.grammar)
    };
    if policy.redact_database_qualifiers { strip_database(&redacted) } else { redacted }
}

/// The plan with literal values replaced in its statement, predicates and text properties. The original plan text
/// (`raw`) is dropped; use [`redact_native`] for that.
pub fn redact_plan(plan: &Plan) -> Plan {
    redact_plan_for(plan, plan.engine.into())
}

pub fn redact_plan_in(view: PlanView<'_>) -> Plan {
    redact_plan_for(view.wire(), view.policy().into())
}

fn redact_plan_for(plan: &Plan, policy: PlanRedaction) -> Plan {
    fn node(n: &PlanNode, policy: PlanRedaction) -> PlanNode {
        let facts = {
            let mut f = n.facts.clone();
            f.selectivity_guess =
                f.selectivity_guess.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
            f.partition_pruning =
                f.partition_pruning.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
            f.join_filter = f.join_filter.as_deref().map(|v| redact_plan_text(v, policy));
            f.storage = f.storage.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.join_buffer = f.join_buffer.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.join_buffer_join_type =
                f.join_buffer_join_type.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.index_method = f.index_method.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.aggregate_strategy =
                f.aggregate_strategy.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
            f.conditions = f.conditions.iter().map(|v| redact_plan_text(v, policy)).collect();
            f.columns_without_statistics =
                f.columns_without_statistics.iter().map(|v| redact_plan_text(v, policy)).collect();
            f.used_key_parts = f.used_key_parts.iter().map(|v| redact_plan_text(v, policy)).collect();
            f.output_columns =
                f.output_columns.as_ref().map(|values| values.iter().map(|v| redact_plan_text(v, policy)).collect());
            f.user_functions = f
                .user_functions
                .iter()
                .map(|v| {
                    let value = redact_plan_text(v, policy);
                    if policy.redact_function_to_two_parts { strip_parts(&value, 2) } else { value }
                })
                .collect();
            for c in &mut f.conversions {
                c.expression = redact_plan_text(&c.expression, policy);
                if let crate::PlanConversionIssue::Other(v) = &mut c.issue {
                    *v = redact_strings_for_grammar(v, policy.grammar);
                }
            }
            if let Some(crate::PlanParentRelationship::Other(v)) = &mut f.parent_relationship {
                *v = redact_strings_for_grammar(v, policy.grammar);
            }
            for mode in [&mut f.actual_execution_mode, &mut f.estimated_execution_mode].into_iter().flatten() {
                if let crate::PlanExecutionMode::Other(v) = mode {
                    *v = redact_strings_for_grammar(v, policy.grammar);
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
            detail: n.detail.as_deref().map(|d| redact_plan_text(d, policy)),
            seek_predicate: n.seek_predicate.as_deref().map(|p| redact_plan_text(p, policy)),
            predicate: n.predicate.as_deref().map(|p| redact_plan_text(p, policy)),
            props: n
                .props
                .iter()
                .map(|(k, v)| (k.clone(), if is_measurement(v) { v.clone() } else { redact_plan_text(v, policy) }))
                .collect(),
            children: n.children.iter().map(|c| node(c, policy)).collect(),
            ..n.clone()
        }
    }
    let mut redacted = Plan {
        view: None,
        statement: plan.statement.as_deref().map(|s| redact_sql_for_grammar(s, policy.grammar)),
        root: node(&plan.root, policy),
        props: redact_props(&plan.props, policy),
        raw: None,
        insights: None,
        ..plan.clone()
    };
    {
        let f = &mut redacted.facts;
        f.flavor = f.flavor.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.server_version = f.server_version.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.memory_grant_warning =
            f.memory_grant_warning.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.compiled_parameters = f.compiled_parameters.as_deref().map(|v| redact_plan_text(v, policy));
        if let Some(context) = &mut f.parameter_context {
            redact_parameter_context_for(context, policy);
        }
        for c in &mut f.conversions {
            c.expression = redact_plan_text(&c.expression, policy);
            if let crate::PlanConversionIssue::Other(v) = &mut c.issue {
                *v = redact_strings_for_grammar(v, policy.grammar);
            }
        }
        f.generic_plan_reason =
            f.generic_plan_reason.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
        f.cost_basis = f.cost_basis.as_deref().map(|v| redact_prose_in_mode_for_grammar(v, policy.grammar, false));
        f.parallelism_blocker = f.parallelism_blocker.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.optimization_early_abort =
            f.optimization_early_abort.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.statistics_maintenance = f.statistics_maintenance.as_deref().map(|v| redact_plan_text(v, policy));
        f.last_run_at = f.last_run_at.as_deref().map(|v| redact_strings_for_grammar(v, policy.grammar));
        f.virtual_indexes = f.virtual_indexes.iter().map(|v| redact_strings_for_grammar(v, policy.grammar)).collect();
    }
    redacted.render_recorded_messages();
    redacted
}

/// Redact safe native parameter metadata without re-evaluating or retaining its original literal values.
pub fn redact_parameter_context(context: &mut crate::plan_facts::PlanParameterContext, engine: Engine) {
    redact_parameter_context_for(context, engine.into());
}

pub fn redact_parameter_context_in(context: &mut crate::plan_facts::PlanParameterContext, policy: PlanPolicy) {
    redact_parameter_context_for(context, policy.into());
}

#[cfg(feature = "telemetry")]
pub(crate) fn redact_mssql_parameter_context(context: &mut crate::plan_facts::PlanParameterContext) {
    let profile = crate::engines::native_policy::mssql();
    let policy = PlanRedaction {
        grammar: profile.grammar(),
        redact_database_qualifiers: profile.redact_database_qualifiers(),
        preserve_subplan_references: profile.preserve_subplan_references(),
        redact_function_to_two_parts: profile.redact_function_to_two_parts(),
        redact_parameter_type_schema: profile.redact_parameter_type_schema(),
    };
    redact_parameter_context_for(context, policy);
}

fn redact_parameter_context_for(context: &mut crate::plan_facts::PlanParameterContext, policy: PlanRedaction) {
    for parameter in &mut context.parameters {
        let name = parameter
            .name
            .as_deref()
            .map(|name| redact_plan_text(name, policy))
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
                if policy.redact_parameter_type_schema {
                    super::mssql::parameter_types::redact(data_type)
                } else {
                    Some(redact_plan_text(data_type, policy))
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
    redact_native_for(raw, engine.grammar(), engine.redact_xml_plan())
}

/// Redact original plan text from a checked view. Pass the raw text and policy from the same `PlanView`.
pub fn redact_native_in(raw: &str, policy: PlanPolicy) -> String {
    redact_native_for(raw, policy.grammar(), policy.redact_xml_plan())
}

pub(crate) fn redact_native_for_profile(raw: &str, profile: &crate::Profile) -> String {
    redact_native_for(raw, profile.grammar(), profile.redact_xml_plan())
}

fn redact_native_for(raw: &str, grammar: &GrammarProfile, redact_xml_plan: bool) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        return if redact_xml_plan {
            super::mssql::showplan::redact_showplan(raw, grammar)
        } else {
            super::mssql::showplan::redaction_failed()
        };
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut value) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        redact_json(&mut value, grammar);
        return serde_json::to_string_pretty(&value).unwrap_or_default();
    }
    raw.lines().map(|line| redact_text_line(line, grammar)).collect::<Vec<_>>().join("\n")
}

fn redact_json(value: &mut serde_json::Value, grammar: &GrammarProfile) {
    match value {
        serde_json::Value::String(s) if !is_measurement(s) => *s = redact_sql_for_grammar(s, grammar),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| redact_json(v, grammar)),
        serde_json::Value::Object(map) => map.values_mut().for_each(|v| redact_json(v, grammar)),
        _ => {}
    }
}

/// Postgres text EXPLAIN and MySQL tree output: what comes before the `(cost=…)`/`(actual …)` figures, and `Key: value`
/// detail lines, may hold literals; the figures are measurements and stay.
fn redact_text_line(line: &str, grammar: &GrammarProfile) -> String {
    let figures = ["(cost=", "(actual ", "(never executed)", "(rows="].iter().filter_map(|m| line.find(m)).min();
    if let Some(at) = figures {
        return format!("{}{}", redact_sql_for_grammar(&line[..at], grammar), &line[at..]);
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
        return format!("{indent}{key}: {}", redact_sql_for_grammar(value, grammar));
    }
    redact_strings_for_grammar(line, grammar)
}

pub use super::mssql::showplan::is_showplan_xml_document;
#[cfg(test)]
pub(crate) use super::mssql::showplan::{test_xml_attribute, test_xml_element_text};
