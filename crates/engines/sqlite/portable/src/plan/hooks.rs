//! Render the temporary index evidence SQLite attaches to its operators.
use culprit_model::i18n::recipe;
use culprit_model::plan::{ContributionInput, InsightArea, InsightDraft, PlanContributions, PlanInsight};
use culprit_model::{Result, t};
use culprit_model::{i18n::MessageValue, message};

use super::{OwnerFacts, SqlitePlanRule};

pub(super) static CONTRIBUTIONS: PlanContributions<OwnerFacts> =
    PlanContributions { runtime_inputs: None, project_type_schema: None, insights, view: |_, _, _| Ok(()) };

fn insights(input: ContributionInput<'_>, _: Option<&OwnerFacts>, out: &mut Vec<PlanInsight>) -> Result<()> {
    let grammar = input.policy.grammar();
    for step in input.plan.nodes() {
        let Some((target, keys)) = step.automatic_index_target() else { continue };
        let table = target.relation.as_str();
        let leaf = culprit_model::plan::format_plan_ident_for_grammar(table, grammar);
        let serves = if input.plan.statement.as_deref().is_some_and(|sql| sql.to_ascii_lowercase().contains("join")) {
            "join"
        } else {
            "other"
        };
        let detail = if keys.is_empty() {
            message!("insight.automatic_index.detail", table = &leaf, serves = MessageValue::keyword(serves))
        } else {
            let formatted_keys: Vec<_> =
                keys.iter().map(|key| culprit_model::plan::format_plan_ident_for_grammar(key, grammar)).collect();
            message!(
                "insight.automatic_index.detail_keys",
                table = &leaf,
                serves = MessageValue::keyword(serves),
                keys = MessageValue::list(&formatted_keys)
            )
        };
        let policy = input.policy;
        let mut draft = InsightDraft::new(SqlitePlanRule::AutomaticIndex.id(), InsightArea::Index, 1.0, vec![step.id]);
        draft.fixed_weight = true;
        draft.title = recipe(|| t!("insight.automatic_index.title", table = &leaf));
        draft.detail = detail;
        draft.fix = message!("insight.automatic_index.fix");
        let parts = target.qualified_parts().unwrap_or_else(|| vec![table]);
        draft.fix_sql = policy.index_advice(&parts, keys, &[], None);
        draft.verify = message!("insight.automatic_index.verify");
        out.push(draft.finish(input.plan, policy));
    }
    Ok(())
}
