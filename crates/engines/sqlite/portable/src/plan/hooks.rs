//! Render the temporary index evidence SQLite attaches to its operators.
use culprit_model::plan::{ContributionInput, InsightArea, InsightDraft, PlanContributions, PlanInsight, PortablePlan};
use culprit_model::sql::clean_identifier;
use culprit_model::{PlanRuleId, Result, t};
use culprit_model::{i18n::MessageValue, message};

use super::OwnerFacts;

pub(super) static CONTRIBUTIONS: PlanContributions<OwnerFacts> =
    PlanContributions { compare_runtime_inputs: None, insights, view: |_, _, _| Ok(()) };

enum SqlitePlanRule {
    AutomaticIndex,
}

impl SqlitePlanRule {
    fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::AutomaticIndex => "automatic-index",
        })
    }
}

fn insights(input: ContributionInput<'_>, _: Option<&OwnerFacts>, out: &mut Vec<PlanInsight>) -> Result<()> {
    let grammar = input.policy.grammar();
    for EngineBuiltIndex { node, table, keys } in engine_built_indexes(input.plan) {
        let raw_leaf = table_leaf(&table);
        // Temporary indexes on catalog relations do not imply an index the caller can create.
        if raw_leaf.to_ascii_lowercase().starts_with("sqlite_") {
            continue;
        }
        let leaf = culprit_model::plan::format_plan_ident_for_grammar(&raw_leaf, grammar);
        let serves = if input.plan.statement.as_deref().is_some_and(|sql| sql.to_ascii_lowercase().contains("join")) {
            "join"
        } else {
            "search"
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
        let mut draft = InsightDraft::new(SqlitePlanRule::AutomaticIndex.id(), InsightArea::Index, 1.0, vec![node]);
        draft.fixed_weight = true;
        draft.title = t!("insight.automatic_index.title", table = &leaf);
        draft.detail = detail;
        draft.fix = message!("insight.automatic_index.fix");
        draft.fix_sql = policy.index_advice(&[&table], &keys, &[], None);
        draft.verify = message!("insight.automatic_index.verify");
        out.push(draft.finish(input.plan, policy));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct EngineBuiltIndex {
    /// The plan step that builds it.
    pub node: u32,
    /// The table, with any alias the plan used resolved to it.
    pub table: String,
    pub keys: Vec<String>,
}

/// Every index `plan` builds for itself on a table; none on engines that don't. One SQLite builds on a common table
/// expression or a subquery it materialized (`MATERIALIZE recent`, `CO-ROUTINE x`, `(subquery-1)`) is on rows that
/// exist only while the statement runs: no index can be created on them, so it isn't listed.
pub fn engine_built_indexes(plan: &PortablePlan) -> Vec<EngineBuiltIndex> {
    let nodes = plan.nodes();
    let transient: Vec<String> = nodes
        .iter()
        .filter_map(|n| {
            let detail = n.detail.as_deref()?.trim();
            let upper = detail.to_ascii_uppercase();
            let rest = ["MATERIALIZE ", "CO-ROUTINE "]
                .iter()
                .find_map(|w| upper.starts_with(w).then(|| &detail[w.len()..]))?;
            Some(rest.split_whitespace().next()?.trim_matches(|c| c == '"' || c == '`').to_ascii_lowercase())
        })
        .collect();
    nodes
        .into_iter()
        .filter_map(|n| {
            let facts = n.facts();
            let built = facts.automatic_index.as_ref()?;
            let table = n
                .names
                .relation
                .as_ref()
                .map(|relation| relation.relation.as_str().to_owned())
                .or_else(|| n.object.clone())
                .unwrap_or_else(|| built.table.clone());
            let leaf = table_leaf(&table).to_ascii_lowercase();
            if table.trim_start().starts_with('(') || transient.contains(&leaf) {
                return None;
            }
            let keys = built.columns.clone();
            Some(EngineBuiltIndex { node: n.id, table, keys })
        })
        .collect()
}

fn table_leaf(table: &str) -> String {
    clean_identifier(table.rsplit('.').next().unwrap_or(table))
}
