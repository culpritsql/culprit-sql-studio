//! Plan tree, `PlanFacts`, `PlanNodeFacts`, and native plan format (Showplan XML, EXPLAIN JSON, text) redaction.

use crate::model::Properties;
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

pub(super) use culprit_model::plan::is_measurement;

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

pub fn redact_plan_in(view: PlanView<'_>) -> Plan {
    let policy = view.policy();
    let mut redacted = redact_plan_for(view.wire(), policy.into());
    redacted.redact_native(&policy).expect("admitted native plan redaction preserves its owner");
    redacted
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
        let mut names = n.names.clone();
        if policy.redact_database_qualifiers {
            for relation in [&mut names.relation, &mut names.partition_parent].into_iter().flatten() {
                relation.catalog = None;
            }
        }
        PlanNode {
            names,
            facts,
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
    let mut portable = crate::PortablePlan {
        view: None,
        statement: plan.statement.as_deref().map(|s| redact_sql_for_grammar(s, policy.grammar)),
        root: node(&plan.root, policy),
        props: redact_props(&plan.props, policy),
        raw: None,
        insights: None,
        ..plan.portable().clone()
    };
    {
        let f = &mut portable.facts;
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
        f.virtual_indexes = f.virtual_indexes.iter().map(|v| redact_strings_for_grammar(v, policy.grammar)).collect();
    }
    if policy.redact_database_qualifiers {
        for hint in &mut portable.index_hints {
            if let Some(target) = &mut hint.target {
                target.catalog = None;
            }
        }
    }
    let mut redacted =
        Plan::from_parts(portable, plan.native().cloned()).expect("redaction preserves the plan owner and tree");
    redacted.render_recorded_messages();
    redacted
}

pub fn redact_parameter_context_in(context: &mut crate::plan_facts::PlanParameterContext, policy: PlanPolicy) {
    redact_parameter_context_for(context, policy.into());
}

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

/// Redact original plan text from a checked view. Pass the raw text and policy from the same `PlanView`.
pub fn redact_native_in(raw: &str, policy: PlanPolicy) -> String {
    redact_native_for(raw, policy.grammar(), policy.redact_xml_plan())
}

#[cfg(feature = "telemetry")]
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
    culprit_model::plan::redact_json_plan(raw, grammar)
        .unwrap_or_else(|| culprit_model::plan::redact_text_plan(raw, grammar))
}

pub use super::mssql::showplan::is_showplan_xml_document;
#[cfg(test)]
pub(crate) use super::mssql::showplan::{test_xml_attribute, test_xml_element_text};
