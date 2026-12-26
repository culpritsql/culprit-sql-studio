//! Plan insights about the optimizer's estimates: missing or stale statistics, and steps whose rows were far from
//! the estimate.

use super::*;
use culprit_model::i18n::recipe;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub(super) fn misestimate(cx: &Cx) -> Vec<InsightDraft> {
    if !cx.node_ids_unique {
        return Vec::new();
    }
    // The plan's misestimates by the one shared rule (`PlanNode::misestimates`), judged here again so a plan saved
    // before that rule reads the same as a fresh one.
    let found: HashMap<u32, f64> = cx.plan.root.misestimates().into_iter().collect();
    // The deepest misestimated operators are the causes; everything above inherits their error.
    let causes: Vec<&PlanNode> = cx
        .nodes
        .iter()
        .filter(|n| found.contains_key(&n.id))
        .filter(|n| {
            let mut below = Vec::new();
            n.children.iter().for_each(|c| c.walk(&mut below));
            !below.iter().any(|b| found.contains_key(&b.id))
        })
        .copied()
        .collect();
    let mut causes = causes;
    causes.sort_by(|a, b| {
        let w = |n: &PlanNode| found[&n.id].abs() * n.rows_out().max(n.est_rows_for_runs()).log10().max(1.0);
        w(b).total_cmp(&w(a))
    });
    causes
        .into_iter()
        .take(2)
        .map(|n| {
            let factor = found[&n.id];
            let est = n.est_rows_for_runs();
            let act = n.rows_out();
            // MySQL's EXPLAIN ANALYZE estimates the filter in a Filter node above the table it reads.
            let subject_node = if n.names.relation.is_some() || n.object.is_some() {
                Some(n)
            } else if n.op == "Filter" {
                first_object_node(n)
            } else {
                None
            };
            let subject_leaf =
                subject_node.and_then(|node| node_table_label(cx.input.policy(), node)).unwrap_or_else(|| n.op.clone());
            let mut above = 0.0;
            // An ancestor's spill is co-occurring evidence, not proof that this mismatch caused it.
            let mut spill_above = false;
            // What was planned from this estimate: joins, sorts, aggregates, spools, parallelism above it.
            let mut consumers = false;
            for p in cx.ancestors(n) {
                above += cx.share(p);
                spill_above |= p.warnings.contains(&PlanWarning::Spill);
                consumers |= matches!(
                    p.kind,
                    NodeKind::Join | NodeKind::Sort | NodeKind::Aggregate | NodeKind::Spool | NodeKind::Parallelism
                ) || p.facts().hash_batches.is_some()
                    || p.facts().hash_aggregate_batches.is_some()
                    || p.facts().hash_build_input.is_some();
            }
            let impact = (cx.subtree(n) + above).min(1.0);
            let mut d =
                InsightDraft::new(PortablePlanRule::Misestimate.id(), InsightArea::Statistics, impact, vec![n.id]);
            d.floor = if factor.abs() >= 100.0 { Severity::Medium } else { Severity::Low };
            if !consumers {
                // Nothing in this plan was sized from it; the statistics still decide other plans on the table.
                d.floor = Severity::Low;
                d.cap = Severity::Low;
            }
            let (many, from) = (plural_n(est), &subject_leaf);
            d.title = if factor >= 0.0 {
                recipe(|| {
                    t!(
                        "insight.misestimate.title_more",
                        n = many,
                        count = rows_text(est),
                        table = from,
                        got = rows_text(act),
                        factor = rows_text(factor.abs())
                    )
                })
            } else {
                recipe(|| {
                    t!(
                        "insight.misestimate.title_fewer",
                        n = many,
                        count = rows_text(est),
                        table = from,
                        got = rows_text(act),
                        factor = rows_text(factor.abs())
                    )
                })
            };
            let cond = conditions(n);
            // Multi-column statistics only describe plain columns; a filter on an expression (id % 4, lower(x)) needs
            // expression statistics instead, so the advice changes.
            let wrapping = column_wrapping(&cond, cx.date_cast_index_use);
            let on_expression = cond.split([' ', '(', ')']).any(|t| matches!(t, "%" | "+" | "-" | "*" | "/"))
                || matches!(wrapping, Ok(Some(_)));
            let unclassified_cast = wrapping.is_err() && !on_expression;
            let cols: Vec<String> = if on_expression || unclassified_cast { Vec::new() } else { filter_columns(&cond) };
            let mut detail = vec![if !consumers {
                message!("insight.misestimate.detail.unused")
            } else if spill_above {
                message!("insight.misestimate.detail.planned_spilled")
            } else {
                message!("insight.misestimate.detail.planned")
            }];
            if cols.len() >= 2 {
                detail.push(message!("insight.misestimate.detail.correlated", columns = MessageValue::list(&cols)));
            } else if on_expression {
                detail.push(message!("insight.misestimate.detail.expression"));
            }
            d.detail = Message::paragraph(detail);
            let target = n.advice_relation(cx.input.policy().plan).or_else(|| {
                (n.op == "Filter")
                    .then(|| first_object_node(n).and_then(|node| node.advice_relation(cx.input.policy().plan)))
                    .flatten()
            });
            (d.fix, d.fix_sql) = match target {
                Some(target) if !unclassified_cast => {
                    let qualified = target.qualified_parts();
                    let columns = cols
                        .iter()
                        .map(|column| culprit_model::SqlIdent::new(column.as_str()))
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap_or_default();
                    let facts = cx.plan.facts();
                    cx.input.policy().statistics_advice(culprit_model::StatisticsAdviceInput {
                        dialect: cx.input.dialect(),
                        grammar: cx.input.policy().grammar(),
                        table_leaf: target.relation.as_str(),
                        target: qualified.as_deref().map(culprit_model::AdviceRelation::Parts),
                        columns: &columns,
                        on_expression,
                        flavor: facts.flavor.as_deref(),
                        server_version: facts.server_version.as_deref(),
                    })
                }
                _ => (message!("insight.misestimate.fix.below"), None),
            };
            d.verify = message!("insight.misestimate.verify");
            d
        })
        .collect()
}
