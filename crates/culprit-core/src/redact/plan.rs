//! Plan tree, `PlanFacts`, `PlanNodeFacts`, and native plan format redaction over `culprit_plans::redact`.

use crate::plan::Plan;
use crate::{PlanPolicy, dialect::GrammarProfile, engines::PlanView};

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql_portable::plan::showplan::is_showplan_xml_document;
#[cfg(test)]
pub(crate) use culprit_mssql_portable::plan::showplan::{test_xml_attribute, test_xml_element_text};
#[cfg(test)]
pub(super) use culprit_plans::redact::is_measurement;

pub fn redact_plan_in(view: PlanView<'_>) -> Plan {
    let policy = view.policy();
    let portable = culprit_plans::redact::redact_portable_plan(
        view.wire().portable(),
        policy,
        Some(culprit_mssql_portable::plan::redact_parameter_type),
    );
    let mut redacted =
        Plan::from_parts(portable, view.wire().native().cloned()).expect("redaction preserves the plan owner and tree");
    redacted.redact_native(&policy).expect("admitted native plan redaction preserves its owner");
    redacted
}

pub fn redact_parameter_context_in(context: &mut crate::plan_facts::PlanParameterContext, policy: PlanPolicy) {
    culprit_plans::redact::redact_parameter_context(
        context,
        policy,
        Some(culprit_mssql_portable::plan::redact_parameter_type),
    );
}

/// Redact original plan text from a checked view. Pass the raw text and policy from the same `PlanView`.
pub fn redact_native_in(raw: &str, policy: PlanPolicy) -> String {
    redact_native_for(raw, policy.plan_profile(), policy.grammar())
}

pub(crate) fn redact_native_for_profile(raw: &str, profile: &crate::Profile) -> String {
    redact_native_for(raw, profile.plan, profile.grammar())
}

fn redact_native_for(raw: &str, plan: &culprit_model::PlanProfile, grammar: &GrammarProfile) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    // The XML handler only runs when the document starts with `<`. Text placed in front of a
    // showplan element would otherwise become a text-plan ellipsis and skip the XML refusal.
    if plan.redact_xml_plan && !trimmed.starts_with('<') && trimmed.contains("<ShowPlanXML") {
        return culprit_mssql_portable::plan::showplan::redact_showplan(raw, grammar);
    }
    culprit_plans::redact::redact_native_for_profile(raw, plan, grammar, |raw, grammar| {
        if plan.redact_xml_plan {
            culprit_mssql_portable::plan::showplan::redact_showplan(raw, grammar)
        } else {
            culprit_mssql_portable::plan::showplan::redaction_failed()
        }
    })
}
