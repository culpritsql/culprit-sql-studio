//! SQL Server retained relational-input and parameter-context plan insight explanation synthesis.
use std::collections::BTreeSet;

use culprit_model::{i18n::Message, message, plan::PlanInsight};

/// Plan-level parameter-sensitivity mechanism classified by portable plan insights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MssqlParameterMechanism {
    CachedLookup { lookup_nodes: BTreeSet<u32> },
    UnderestimatedSeek,
    CachedSelectiveScan { scan_nodes: BTreeSet<u32> },
}

/// Synthesized mechanism, action, verification, and limitation wording for a retained SQL Server plan.
#[derive(Clone, Debug, PartialEq)]
pub struct MssqlRelationalExplanation {
    pub mechanism: Option<Message>,
    pub action: Option<Message>,
    pub verify: Option<Message>,
    pub execution_limit: Message,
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
/// relational-input and parameter-context findings. A display-only plan cannot authorize
/// retained wording. The caller must compute its insights from the native evidence.
pub fn explain_relational_and_parameter_insights(
    all_items: &[PlanInsight],
    qualified_relational: &BTreeSet<u32>,
    parameter_mechanism: Option<&MssqlParameterMechanism>,
) -> Option<MssqlRelationalExplanation> {
    let mut mechanisms = Vec::new();
    let mut actions = Vec::new();
    let mut verifies = Vec::new();
    if !qualified_relational.is_empty() {
        let involved = |item: &PlanInsight| item.nodes.iter().any(|id| qualified_relational.contains(id));
        let direct = all_items.iter().filter(|item| involved(item));
        let competing =
            all_items.iter().filter(|item| !involved(item) && is_competing_relational_rule(item.rule.as_str()));
        let mut details = vec![message!("view.relational_input_question.retained_context")];
        actions.push(message!("view.relational_input_question.action"));
        for item in direct.chain(competing) {
            details.push(item.detail.source()?.clone());
            if !item.fix.is_empty() {
                let fix = item.fix.source()?;
                if !actions.contains(fix) {
                    actions.push(fix.clone());
                }
            }
        }
        mechanisms.push(Message::paragraph(details));
        verifies.push(message!("view.relational_input_question.verify"));
    }
    if let Some(mechanism) = parameter_mechanism
        && let Some(context) = all_items.iter().find(|item| item.rule.as_str() == "parameter-context")
    {
        let (detail, action, verify) = parameter_wording(all_items, context, mechanism)?;
        mechanisms.push(detail);
        actions.push(action);
        verifies.push(verify);
    }
    Some(MssqlRelationalExplanation {
        mechanism: paragraphs(mechanisms),
        action: paragraphs(actions),
        verify: paragraphs(verifies),
        execution_limit: message!("view.relational_input_question.execution_limit"),
    })
}

fn paragraphs(messages: Vec<Message>) -> Option<Message> {
    (!messages.is_empty()).then(|| Message::sequence(messages, "\n\n"))
}

fn parameter_wording(
    items: &[PlanInsight],
    context: &PlanInsight,
    mechanism: &MssqlParameterMechanism,
) -> Option<(Message, Message, Message)> {
    let mut detail = context.detail.source()?.clone();
    let mut action = context.fix.source()?.clone();
    let mut verify = context.verify.source()?.clone();
    let matching = |rule: &str, nodes: &BTreeSet<u32>| {
        items.iter().find(|item| item.rule.as_str() == rule && item.nodes.iter().any(|id| nodes.contains(id)))
    };
    match mechanism {
        MssqlParameterMechanism::CachedLookup { lookup_nodes } => {
            if let Some(lookup) = matching("key-lookups", lookup_nodes) {
                detail = Message::append_paragraph(detail, lookup.detail.source()?.clone());
                action = lookup.fix.source()?.clone();
                verify = lookup.verify.source()?.clone();
            }
        }
        MssqlParameterMechanism::UnderestimatedSeek => {
            action = Message::append_paragraph(action, message!("insight.parameter_context.access_fix"));
        }
        MssqlParameterMechanism::CachedSelectiveScan { scan_nodes } => {
            if let Some(scan) = matching("scan-filter", scan_nodes) {
                detail = Message::append_paragraph(detail, scan.detail.source()?.clone());
                action = Message::append_paragraph(action, scan.fix.source()?.clone());
            }
        }
    }
    Some((detail, action, verify))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        Severity,
        plan::{InsightArea, PortablePlanRule},
    };

    #[test]
    fn only_a_recomputed_plan_can_supply_retained_recommendations() {
        let detail = message!("view.relational_input_question.retained_context");
        let fix = message!("insight.parameter_context.access_fix");
        let insight = PlanInsight {
            rule: PortablePlanRule::ScanFilter.id(),
            area: InsightArea::Index,
            severity: Severity::Medium,
            impact: 0.5,
            fixed_weight: false,
            nodes: vec![7],
            title: detail.render(),
            detail: detail.into(),
            fix: fix.clone().into(),
            fix_sql: None,
            verify: message!("view.relational_input_question.verify").into(),
            index_hint: None,
            scan_context: None,
        };
        let matching = BTreeSet::from([7]);
        let insights = [insight.clone(), insight];
        let words = explain_relational_and_parameter_insights(&insights, &matching, None).unwrap();
        assert!(words.mechanism.unwrap().is_catalog_message());
        assert_eq!(
            words.action,
            Some(Message::sequence(vec![message!("view.relational_input_question.action"), fix], "\n\n"))
        );
        let imported: Vec<PlanInsight> = serde_json::from_slice(&serde_json::to_vec(&insights).unwrap()).unwrap();
        assert_eq!(imported, insights);
        assert!(explain_relational_and_parameter_insights(&imported, &matching, None).is_none());
    }

    #[test]
    fn recognizes_competing_mssql_relational_plan_rules() {
        assert!(is_competing_relational_rule("implicit-conversion"));
        assert!(is_competing_relational_rule("memory-grant-feedback"));
        assert!(!is_competing_relational_rule("parameter-context"));
    }
}
