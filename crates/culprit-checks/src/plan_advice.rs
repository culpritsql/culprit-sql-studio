//! Portable plan-advice helpers shared across check and presentation boundaries.

pub mod catalog;

use culprit_model::dialect::GrammarProfile;
use culprit_model::plan::view::PlanView as PresentedPlanView;
use culprit_model::plan::{NativePlanFacts, NodeKind, PlanNode, PlanRegistration, PlanRuleId, PlanWire, SCAN_ROWS};
use culprit_model::{EngineId, EngineOwners, engine_access::PlanView};
use culprit_model::{Result, Severity, t};
use culprit_model::{i18n::Message, message};
use culprit_plans::insights::{PlanInsight, PlanInsights};

pub fn store_presentation<F: NativePlanFacts>(
    plan: &mut PlanWire<F>,
    insights: PlanInsights,
    view: PresentedPlanView,
) -> Result<()> {
    plan.edit_portable(|plan| {
        plan.insights = Some(insights);
        plan.view = Some(view);
        Ok(())
    })
}

/// A retained plan has no current run measurements. Reassess it under its
/// admitted owner and keep the original retention restriction on every item.
pub fn present_retained<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    plan: &mut PlanWire<F>,
    note: &str,
    registrations: &[PlanRegistration<F, E>],
    admit: impl for<'p> FnOnce(&'p PlanWire<F>) -> Result<Option<PlanView<'p, F>>>,
) -> Result<()> {
    let Some(view) = admit(plan)? else { return Ok(()) };
    let input = crate::plan_presentation::PlanInput::from_view(view);
    let items = crate::plan_presentation::insights_in(input, registrations)
        .map_or_else(|_| Vec::new(), |insights| insights.items);
    let insights = retained_insights_from(items, note);
    let view = crate::plan_presentation::project_in(input, None, None, Some(&insights), registrations)?;
    store_presentation(plan, insights, view)
}

fn retained_insights_from(mut items: Vec<PlanInsight>, note: &str) -> PlanInsights {
    for item in &mut items {
        item.severity = Severity::Low;
        item.fix_sql = None;
    }
    PlanInsights { scan_context: Some(true), items, note: Some(note.into()) }
}

fn growth_note<F: NativePlanFacts>(plan: &PlanWire<F>) -> Option<String> {
    plan.nodes()
        .into_iter()
        .any(|n| {
            n.kind == NodeKind::Scan
                && n.predicate.is_some()
                && n.table_rows.is_some_and(|rows| rows > 0.0 && rows < SCAN_ROWS)
                && !n.facts().partition_pruning.is_some()
        })
        .then(|| t!("view.plan_advice.growth"))
}

fn compose_plan_insights<F: NativePlanFacts>(
    portable: culprit_plans::insights::PlanInput<'_>,
    plan: &PlanWire<F>,
    mut items: Vec<PlanInsight>,
    history: bool,
    material: bool,
    downgrade_rules: &[PlanRuleId],
) -> PlanInsights {
    let context = if history {
        Some(message!("view.plan_advice.context.history"))
    } else if !material && !items.is_empty() {
        Some(message!("view.plan_advice.context.not_material"))
    } else {
        None
    };
    for i in &mut items {
        if let Some(context) = &context {
            i.scan_context = Some(true);
            i.severity = Severity::Low;
            i.fix_sql = None;
            i.fix = Message::prepend_paragraph(context.clone(), i.fix.message()).into();
        }
        if downgrade_rules.contains(&i.rule) {
            i.severity = Severity::Low;
            i.fix_sql = None;
        }
    }
    let growth = growth_note(plan);
    let notes: Vec<_> =
        [culprit_plans::insights::coverage_note_in(portable), context.map(|message| message.render()), growth]
            .into_iter()
            .flatten()
            .collect();
    let note = (!notes.is_empty()).then(|| notes.join(" "));
    PlanInsights { scan_context: Some(true), items, note }
}

pub fn scan_filter_predicate(node: &PlanNode) -> Option<String> {
    match (node.seek_predicate.as_deref(), node.predicate.as_deref()) {
        (Some(seek), Some(pred)) if node.kind == NodeKind::Seek => Some(format!("{seek} AND {pred}")),
        (_, Some(pred)) => Some(pred.to_string()),
        _ => None,
    }
}

pub fn lookup_output_columns(
    grammar: &GrammarProfile,
    catalog: &[&str],
    output_columns: &[String],
    synthetic_column_prefixes: &[&str],
) -> (Vec<String>, bool) {
    let mut unknown = false;
    let include = output_columns
        .iter()
        .filter(|s| !s.is_empty() && !synthetic_column_prefixes.iter().any(|prefix| s.starts_with(prefix)))
        .map(|column| match lookup_column_name(grammar, catalog, column) {
            Some(name) => name.to_owned(),
            None => {
                unknown = true;
                column.clone()
            }
        })
        .collect();
    (include, unknown)
}

pub fn lookup_column_name<'a>(grammar: &GrammarProfile, catalog: &[&'a str], name: &str) -> Option<&'a str> {
    let mut direct = catalog.iter().copied().filter(|column| *column == name);
    if let Some(column) = direct.next() {
        return direct.next().is_none().then_some(column);
    }
    if !name.starts_with(['[', '"', '`']) {
        return None;
    }
    let parts = culprit_model::dialect::catalog_identifier_parts_for_grammar(grammar, name)?;
    let [identifier] = parts.as_slice() else { return None };
    let mut candidates = catalog.iter().copied().filter(|column| identifier.could_name(column));
    let column = candidates.next()?;
    candidates.next().is_none().then_some(column)
}

#[cfg(test)]
mod tests;
