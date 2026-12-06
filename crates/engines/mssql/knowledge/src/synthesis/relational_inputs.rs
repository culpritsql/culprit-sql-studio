//! SQL Server retained relational-input and parameter-context plan insight explanation synthesis.
use std::collections::BTreeSet;

use culprit_model::{plan::PlanInsight, t};

/// Plan-level parameter-sensitivity mechanism classified by portable plan insights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MssqlParameterMechanism {
    CachedLookup { lookup_nodes: BTreeSet<u32> },
    UnderestimatedSeek,
    CachedSelectiveScan { scan_nodes: BTreeSet<u32> },
}

/// Synthesized mechanism, action, verification, and limitation wording for a retained SQL Server plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MssqlRelationalExplanation {
    pub mechanism: Option<String>,
    pub action: Option<String>,
    pub verify: Option<String>,
    pub execution_limit: String,
}

/// Whether `rule` is one of the competing SQL Server plan-insight rules surfaced alongside
/// qualified relational-input nodes.
pub fn is_competing_relational_rule(rule: &str) -> bool {
    matches!(
        rule,
        "implicit-conversion" | "spill" | "memory-grant" | "memory-grant-feedback" | "misestimate" | "nested-loops"
    )
}

/// Build the mechanism, action, verification, and execution-limit text for retained SQL Server
/// relational-input and parameter-context findings.
pub fn explain_relational_and_parameter_insights(
    all_items: &[PlanInsight],
    qualified_relational: &BTreeSet<u32>,
    parameter_mechanism: Option<&MssqlParameterMechanism>,
) -> MssqlRelationalExplanation {
    let mut mechanisms = Vec::new();
    let mut actions = Vec::new();
    let mut verifies = Vec::new();

    if !qualified_relational.is_empty() {
        let relational_insights = all_items
            .iter()
            .filter(|insight| insight.nodes.iter().any(|node| qualified_relational.contains(node)))
            .collect::<Vec<_>>();
        let competing_insights = all_items
            .iter()
            .filter(|insight| {
                !insight.nodes.iter().any(|node| qualified_relational.contains(node))
                    && is_competing_relational_rule(insight.rule.as_str())
            })
            .collect::<Vec<_>>();
        let details = relational_insights
            .iter()
            .chain(&competing_insights)
            .map(|insight| insight.detail.as_str())
            .collect::<Vec<_>>();
        let context = t!("view.relational_input_question.retained_context");
        mechanisms.push(if details.is_empty() { context } else { format!("{context} {}", details.join(" ")) });
        push_once(&mut actions, t!("view.relational_input_question.action"));
        for insight in relational_insights.into_iter().chain(competing_insights) {
            if !insight.fix.is_empty() {
                push_once(&mut actions, insight.fix.clone());
            }
        }
        verifies.push(t!("view.relational_input_question.verify"));
    }

    if let Some(mechanism) = parameter_mechanism
        && let Some((param_mech, param_action, param_verify)) = render_parameter_mechanism(all_items, mechanism)
    {
        mechanisms.push(param_mech);
        actions.push(param_action);
        verifies.push(param_verify);
    }

    MssqlRelationalExplanation {
        mechanism: (!mechanisms.is_empty()).then(|| mechanisms.join("\n\n")),
        action: (!actions.is_empty()).then(|| actions.join("\n\n")),
        verify: (!verifies.is_empty()).then(|| verifies.join("\n\n")),
        execution_limit: t!("view.relational_input_question.execution_limit"),
    }
}

fn render_parameter_mechanism(
    items: &[PlanInsight],
    mechanism: &MssqlParameterMechanism,
) -> Option<(String, String, String)> {
    let param_ctx = items.iter().find(|item| item.rule.as_str() == "parameter-context")?;
    match mechanism {
        MssqlParameterMechanism::CachedLookup { lookup_nodes } => {
            let lookup = items.iter().find(|item| {
                item.rule.as_str() == "key-lookups" && item.nodes.iter().any(|id| lookup_nodes.contains(id))
            });
            let detail = match lookup {
                Some(lookup) => format!("{} {}", param_ctx.detail, lookup.detail),
                None => param_ctx.detail.clone(),
            };
            let action = lookup.map_or_else(|| param_ctx.fix.clone(), |item| item.fix.clone());
            let verify = lookup.map_or_else(|| param_ctx.verify.clone(), |item| item.verify.clone());
            Some((detail, action, verify))
        }
        MssqlParameterMechanism::UnderestimatedSeek => {
            let action = format!("{} {}", param_ctx.fix, t!("insight.parameter_context.access_fix"));
            Some((param_ctx.detail.clone(), action, param_ctx.verify.clone()))
        }
        MssqlParameterMechanism::CachedSelectiveScan { scan_nodes } => {
            let scan = items.iter().find(|item| {
                item.rule.as_str() == "scan-filter" && item.nodes.iter().any(|id| scan_nodes.contains(id))
            });
            let detail = match scan {
                Some(scan) => format!("{} {}", param_ctx.detail, scan.detail),
                None => param_ctx.detail.clone(),
            };
            let action = match scan {
                Some(scan) => format!("{} {}", param_ctx.fix, scan.fix),
                None => param_ctx.fix.clone(),
            };
            Some((detail, action, param_ctx.verify.clone()))
        }
    }
}

fn push_once(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::is_competing_relational_rule;

    #[test]
    fn recognizes_competing_mssql_relational_plan_rules() {
        assert!(is_competing_relational_rule("implicit-conversion"));
        assert!(is_competing_relational_rule("memory-grant-feedback"));
        assert!(!is_competing_relational_rule("parameter-context"));
    }
}
