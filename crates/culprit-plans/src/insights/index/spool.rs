//! Native spool advice. The fact's declared owner selects this contribution.

use culprit_core::{EngineId, EngineOwners, plan_facts::PlanIndexSpool};

use super::*;

pub(in crate::insights) const EAGER_SPOOL_OWNER: EngineId =
    <PlanIndexSpool as EngineOwners<EngineId>>::FIXED_OWNER.expect("native spool fact declares its owner");

pub(in crate::insights) fn is_eager_index_spool(input: PlanInput<'_>, node: &PlanNode) -> bool {
    node.kind == NodeKind::Spool
        && node.facts().index_spool == Some(PlanIndexSpool::Eager)
        && input.engine() == EAGER_SPOOL_OWNER
}

pub(in crate::insights) fn eager_spool(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    for n in cx.nodes.iter().filter(|n| is_eager_index_spool(cx.input, n)) {
        let table = first_object(n);
        // The spool's keys as columns of the table: an optimizer value (Expr1003, computed below the spool) is no
        // column an index on the table could have.
        let keys: Vec<String> = filter_columns(n.seek_predicate.as_deref().unwrap_or(""))
            .into_iter()
            .filter(|k| is_column_operand(k))
            .collect();
        let include = output_columns(n);
        let rows = n.children.first().map_or(0.0, rows_out);
        let impact = cx.subtree(n);
        let mut d = Draft::new(MssqlPlanRule::EagerSpool.id(), InsightArea::Index, impact, vec![n.id]);
        d.index_subject_node = first_object_node(n).map(|subject| subject.id);
        d.floor = Severity::Medium;
        let (named, leaf) = (known(table.is_some()), table.as_deref().map(table_leaf).unwrap_or_default());
        d.title = t!("insight.eager_spool.title", named = named, table = &leaf);
        d.detail = if keys.is_empty() {
            t!("insight.eager_spool.detail", n = rows, rows = format::count(rows), named = named, table = &leaf)
        } else {
            t!(
                "insight.eager_spool.detail_keys",
                n = rows,
                rows = format::count(rows),
                named = named,
                table = &leaf,
                keys = format::list(&keys)
            )
        };
        d.fix = if keys.is_empty() { t!("insight.eager_spool.fix_computed") } else { t!("insight.eager_spool.fix") };
        // Nothing to create on a table the plan doesn't name.
        if let Some(input) = relational_input_for_target(n, table.as_deref()) {
            d.fix = statistics::relational_input_advice(input, &leaf);
            d.verify = t!("insight.relational_input.verify");
        } else {
            d.fix_sql = table.and_then(|table| index_sql_in(cx.input, &table, &keys, &include, None));
            d.verify = t!("insight.eager_spool.verify");
        }
        out.push(d);
    }
    out
}

fn relational_input_for_target(
    node: &PlanNode,
    object: Option<&str>,
) -> Option<culprit_core::plan_facts::RelationalInputKind> {
    let object = object?;
    let mut nodes = Vec::new();
    node.walk(&mut nodes);
    let kinds = nodes
        .into_iter()
        .filter(|node| node.object.as_deref() == Some(object))
        .map(relational_input_kind)
        .collect::<Vec<_>>();
    let input = kinds.iter().find_map(|kind| *kind)?;
    Some(if kinds.iter().all(|kind| *kind == Some(input)) {
        input
    } else {
        culprit_core::plan_facts::RelationalInputKind::Unknown
    })
}
