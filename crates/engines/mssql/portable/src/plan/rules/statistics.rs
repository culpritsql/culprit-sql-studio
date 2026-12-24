use super::predicates::identifiers;
use super::*;
use culprit_model::i18n::recipe;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

#[derive(Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct StaleIndexStatistics {
    pub table: String,
    pub columns: Vec<String>,
    pub indexes: Vec<String>,
    pub table_rows: Option<f64>,
}

pub fn stale_index_statistics(plan: &PortablePlan, policy: &'static PlanPolicy) -> Option<StaleIndexStatistics> {
    if plan.engine != crate::ID || *policy.id != crate::ID {
        return None;
    }
    let cx = Cx::new(plan, policy);
    let (node, columns) =
        cx.nodes.iter().find_map(|node| missing_statistics_columns(node).map(|cols| (*node, cols)))?;
    keys_without_statistics(&cx, node, columns)
}

fn missing_statistics_columns(node: &PlanNode) -> Option<&[String]> {
    use culprit_model::plan_facts::RelationalInputKind::{LocalTableVariable, TableValuedParameter};
    (node.warnings.contains(&PlanWarning::MissingStatistics)
        && !matches!(relational_input_kind(node), Some(LocalTableVariable | TableValuedParameter)))
    .then_some(&node.facts().columns_without_statistics)
}

pub(super) fn missing_statistics(cx: &Cx) -> Vec<Draft> {
    cx.nodes
        .iter()
        .filter_map(|n| missing_statistics_columns(n).map(|evidence| (*n, evidence)))
        .take(1)
        .map(|(n, columns)| {
            let mut d =
                Draft::new(MssqlPlanRule::MissingStatistics.id(), InsightArea::Statistics, cx.subtree(n), vec![n.id]);
            d.cap = Severity::Low;
            let grammar = cx.policy.grammar();
            let formatted_columns: Vec<String> =
                columns.iter().map(|c| culprit_model::plan::format_plan_ident_for_grammar(c, grammar)).collect();
            d.title = recipe(|| {
                t!(
                    "insight.missing_statistics.title",
                    named = known(!formatted_columns.is_empty()),
                    columns = formatted_columns.join(", ")
                )
            });
            d.detail = match keys_without_statistics(cx, n, columns) {
                Some(context) => stale_index_statistics_message(&context, None),
                None => message!("insight.missing_statistics.detail"),
            };
            if let Some(kind) = relational_input_kind(n) {
                d.fix = relational_input_advice(kind, &what_for(n, cx.policy.grammar()));
            } else {
                d.fix = message!("insight.missing_statistics.fix");
                d.fix_sql = Some(culprit_model::AdviceSql::from_fragment(crate::advice_fragments::INSPECT_AUTO_STATS));
            }
            d.verify = message!("insight.missing_statistics.verify");
            d
        })
        .collect()
}

pub(super) fn relational_input_advice(kind: culprit_model::plan_facts::RelationalInputKind, table: &str) -> Message {
    use culprit_model::plan_facts::RelationalInputKind::*;
    match kind {
        TableValuedParameter => message!("insight.misestimate.fix.tvp", table = table),
        LocalTableVariable => message!("insight.misestimate.fix.local_table_variable", table = table),
        TemporaryTable => message!("insight.misestimate.fix.temporary_table", table = table),
        TableValuedFunction => message!("insight.misestimate.fix.tvf", table = table),
        Unknown => message!("insight.misestimate.fix.unknown_relational_input", table = table),
    }
}

fn node_leaf_raw(n: &PlanNode) -> Option<String> {
    n.names
        .relation
        .as_ref()
        .map(|relation| relation.relation.as_str().to_owned())
        .or_else(|| n.object.as_deref().map(table_leaf))
}

fn keys_without_statistics(cx: &Cx, n: &PlanNode, columns: &[String]) -> Option<StaleIndexStatistics> {
    let grammar = cx.policy.grammar();
    let table = object_label(n, grammar)?;
    let leaf = node_leaf_raw(n).unwrap_or_else(|| table_leaf(&table));
    let raw_columns: Vec<String> = columns.iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    if raw_columns.is_empty() {
        return None;
    }
    let mut indexes = raw_columns.iter().map(|c| index_seeked_on(cx, &leaf, c)).collect::<Option<Vec<_>>>()?;
    indexes.dedup();
    let columns: Vec<String> =
        raw_columns.iter().map(|c| culprit_model::plan::format_plan_ident_for_grammar(c, grammar)).collect();
    let table_rows = n.table_rows.or_else(|| {
        cx.nodes
            .iter()
            .filter(|m| node_leaf_raw(m).is_some_and(|o| o.eq_ignore_ascii_case(&leaf)))
            .find_map(|m| m.table_rows)
    });
    Some(StaleIndexStatistics { table, columns, indexes, table_rows })
}

pub fn stale_index_statistics_detail(s: &StaleIndexStatistics, catalog: Option<&str>) -> String {
    stale_index_statistics_message(s, catalog).render()
}
fn stale_index_statistics_message(s: &StaleIndexStatistics, catalog: Option<&str>) -> Message {
    let mut detail = vec![message!(
        "insight.missing_statistics.seek_keys",
        columns = MessageValue::list(&s.columns),
        indexes = MessageValue::list(&s.indexes)
    )];
    detail
        .extend(catalog.map(|said| message!("insight.missing_statistics.catalog", said = said.trim_end_matches('.'))));
    Message::paragraph(detail)
}

fn index_seeked_on(cx: &Cx, leaf: &str, column: &str) -> Option<String> {
    let grammar = cx.policy.grammar();
    cx.nodes.iter().find_map(|n| {
        let same_table = node_leaf_raw(n).is_some_and(|o| o.eq_ignore_ascii_case(leaf));
        let keyed = n.seek_predicate.as_deref().is_some_and(|seek| {
            top_level_and(seek)
                .into_iter()
                .any(|part| identifiers(part).first().is_some_and(|k| k.eq_ignore_ascii_case(column)))
        });
        if !(same_table && keyed) {
            return None;
        }
        n.names
            .index
            .as_ref()
            .map(|index| culprit_model::plan::format_plan_ident_for_grammar(index.as_str(), grammar))
            .or_else(|| n.index.as_deref().map(table_leaf))
    })
}
