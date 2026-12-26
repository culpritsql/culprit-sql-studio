use super::predicates::filter_columns;
use super::*;
use crate::plan::is_column_operand;
use culprit_model::SqlIdent;
use culprit_model::i18n::recipe;
use culprit_model::plan::PlanIndexHint;
use culprit_model::plan_facts::PlanIndexSpool;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub(super) fn index_sql_for_policy(
    policy: PlanPolicy,
    table: &culprit_model::PlanRelationName,
    keys: &[culprit_model::SqlIdent],
    include: &[culprit_model::SqlIdent],
    kind: Option<&str>,
) -> Option<culprit_model::AdviceSql> {
    let keys = keys.iter().map(ToString::to_string).collect::<Vec<_>>();
    let include = include.iter().map(ToString::to_string).collect::<Vec<_>>();
    policy.index_advice(&table.qualified_parts()?, &keys, &include, kind)
}

pub(super) fn output_columns(n: &PlanNode) -> Vec<String> {
    n.facts()
        .output_columns
        .as_ref()
        .map(|list| list.iter().filter(|c| !c.is_empty() && !c.starts_with("Expr")).cloned().collect())
        .unwrap_or_default()
}

fn lookups(n: &PlanNode) -> f64 {
    n.act_executions.unwrap_or(n.est_executions).max(n.rows_out())
}

fn many_lookups(n: &PlanNode) -> bool {
    n.kind == NodeKind::Lookup && lookups(n) >= MANY_RUNS
}

pub(super) fn key_lookups(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    let grammar = cx.policy.grammar();
    for n in cx.nodes.iter().filter(|n| many_lookups(n)) {
        let runs = lookups(n);
        let table = what_for(n, grammar);
        let cols = output_columns(n);
        let seek = cx
            .parent(n)
            .and_then(PlanNode::direct_index_lookup)
            .filter(|(_, lookup)| lookup.id == n.id)
            .map(|(access, _)| access);
        let index = seek
            .and_then(|access| access.names.index.as_ref())
            .map(|name| culprit_model::plan::format_plan_ident_for_grammar(name.as_str(), grammar));
        let impact = cx.share(n) + cx.parent(n).filter(|p| p.kind == NodeKind::Join).map_or(0.0, |p| cx.share(p));
        let mut nodes = vec![n.id];
        nodes.extend(seek.map(|access| access.id));
        // The share only where the plan states one (`stated_share`).
        let together = cx
            .states_share(&nodes)
            .then(|| message!("insight.key_lookups.together", share = MessageValue::Percent(impact)));
        let mut d = Draft::new(MssqlPlanRule::KeyLookups.id(), InsightArea::Index, impact, nodes);
        // An estimated plan says how many lookups the optimizer expects, not how many a run made.
        let measured = n.act_executions.is_some() || n.act_rows.is_some();
        let many = plural_n(runs);
        d.title = if measured {
            recipe(|| t!("insight.key_lookups.title.measured", n = many, count = rows_text(runs), table = &table))
        } else {
            recipe(|| t!("insight.key_lookups.title.estimated", n = many, count = rows_text(runs), table = &table))
        };
        let heap = n.op.starts_with("RID");
        let mut detail = vec![match (&index, cols.is_empty()) {
            (Some(ix), false) => message!(
                "insight.key_lookups.detail.index",
                index = ix,
                columns = MessageValue::list(&cols),
                table = &table,
                op = &n.op
            ),
            _ => message!("insight.key_lookups.detail.lookup", table = &table, op = &n.op),
        }];
        detail.extend(together);
        d.detail = Message::paragraph(detail);
        // Said in words only: rebuilding the index needs its whole definition (key order, existing included columns,
        // uniqueness, filter, compression), which the plan doesn't carry.
        let (named, columns) = (known(!cols.is_empty()), MessageValue::list(&cols));
        let (indexed, index_name) = (known(index.is_some()), index.clone().unwrap_or_default());
        d.fix = match (&index, heap) {
            (_, true) => Message::paragraph(vec![
                message!("insight.key_lookups.fix.heap", table = &table),
                message!(
                    "insight.key_lookups.fix.heap_cover",
                    named = MessageValue::keyword(named),
                    columns = &columns,
                    indexed = MessageValue::keyword(indexed),
                    index = &index_name
                ),
            ]),
            (Some(ix), false) => {
                message!(
                    "insight.key_lookups.fix.cover_index",
                    named = MessageValue::keyword(named),
                    columns = &columns,
                    index = ix
                )
            }
            (None, false) => {
                message!("insight.key_lookups.fix.cover", named = MessageValue::keyword(named), columns = &columns)
            }
        };
        d.verify = message!(
            "insight.key_lookups.verify",
            op = &n.op,
            indexed = MessageValue::keyword(indexed),
            index = &index_name
        );
        if let Some(parameterized) = parameters::LookupWork::from_plan(cx, n) {
            d = parameterized.enrich(d);
        }
        out.push(d);
    }
    out
}

/// Only an actionable, directly paired lookup can already be proposing a hint's covering index.
struct LookupCoverage<'a> {
    table: &'a culprit_model::PlanRelationName,
    keys: Vec<String>,
    outputs: Vec<String>,
}

impl<'a> LookupCoverage<'a> {
    fn from_join(join: &'a PlanNode) -> Option<Self> {
        let (access, lookup) = join.direct_index_lookup()?;
        if !many_lookups(lookup) {
            return None;
        }
        let table = lookup.names.relation.as_ref()?;
        let keys = filter_columns(&conditions(access));
        (!keys.is_empty()).then(|| Self { table, keys, outputs: output_columns(lookup) })
    }

    fn covers(&self, hint: &PlanIndexHint) -> bool {
        hint.target.as_ref().is_some_and(|target| same_original_subject(self.table, target))
            && self.keys.len() == hint.equality.len() + hint.inequality.len()
            && self
                .keys
                .iter()
                .zip(hint.equality.iter().chain(&hint.inequality))
                .all(|(key, requested)| key.eq_ignore_ascii_case(requested.as_str()))
            && hint
                .include
                .iter()
                .all(|requested| self.outputs.iter().any(|column| column.eq_ignore_ascii_case(requested.as_str())))
    }
}

pub(super) fn missing_index_hint(cx: &Cx) -> Vec<Draft> {
    let policy = *cx.policy;
    let lookups: Vec<_> = cx.nodes.iter().filter_map(|node| LookupCoverage::from_join(node)).collect();
    let mut hints: Vec<_> =
        cx.plan.index_hints.iter().filter(|hint| !lookups.iter().any(|lookup| lookup.covers(hint))).collect();
    hints.sort_by(|a, b| b.impact_pct.total_cmp(&a.impact_pct));
    hints
        .into_iter()
        .take(3)
        .map(|h| {
            let grammar = policy.grammar();
            let target = h.target.as_ref();
            let table = target.map_or_else(String::new, |target| {
                culprit_model::plan::format_plan_relation_for_grammar(target, grammar)
            });
            let node = cx
                .nodes
                .iter()
                .filter(|n| {
                    n.names
                        .relation
                        .as_ref()
                        .zip(target)
                        .is_some_and(|(node, target)| same_original_subject(node, target))
                })
                .max_by(|a, b| a.self_cost.total_cmp(&b.self_cost))
                .copied();
            let keys: Vec<String> = h
                .equality
                .iter()
                .chain(&h.inequality)
                .map(|c| culprit_model::plan::format_plan_ident_for_grammar(c.as_str(), grammar))
                .collect();
            let include: Vec<String> = h
                .include
                .iter()
                .map(|c| culprit_model::plan::format_plan_ident_for_grammar(c.as_str(), grammar))
                .collect();
            let impact = node.map_or(0.0, |n| cx.share(n)).max(h.impact_pct / 100.0 * 0.5);
            let mut d = Draft::new(
                MssqlPlanRule::MissingIndexHint.id(),
                InsightArea::Index,
                impact,
                node.map(|n| vec![n.id]).unwrap_or_default(),
            );
            d.index_hint = Some(h.clone());
            d.title = recipe(|| {
                t!(
                    "insight.missing_index_hint.title",
                    table = &table,
                    keys = format::list(&keys),
                    share = format::percent(h.impact_pct / 100.0)
                )
            });
            let leaf = target.map_or_else(String::new, |name| {
                culprit_model::plan::format_plan_ident_for_grammar(name.relation.as_str(), grammar)
            });
            d.detail = match node {
                Some(n) => message!(
                    "insight.missing_index_hint.detail_read",
                    table = &table,
                    n = n.rows_read_or_out(),
                    rows = MessageValue::Count(n.rows_read_or_out()),
                    op = &n.op,
                    leaf = &leaf
                ),
                None => message!("insight.missing_index_hint.detail", table = &table, leaf = &leaf),
            };
            d.fix = if include.is_empty() {
                message!("insight.missing_index_hint.fix", keys = MessageValue::list(&keys))
            } else {
                message!(
                    "insight.missing_index_hint.fix_include",
                    keys = MessageValue::list(&keys),
                    include = MessageValue::list(&include)
                )
            };
            let keys = h.equality.iter().chain(&h.inequality).cloned().collect::<Vec<_>>();
            d.fix_sql = target.and_then(|table| index_sql_for_policy(policy, table, &keys, &h.include, None));
            d.verify = message!("insight.missing_index_hint.verify", table = &leaf);
            d
        })
        .collect()
}

pub(super) fn many_to_many(cx: &Cx) -> Vec<Draft> {
    cx.nodes
        .iter()
        .filter(|n| n.op == "Merge Join" && (n.facts().many_to_many == Some(true)))
        .take(1)
        .map(|n| {
            let mut d = Draft::new(MssqlPlanRule::ManyToMany.id(), InsightArea::Index, cx.share(n), vec![n.id]);
            d.cap = Severity::Medium;
            d.title = recipe(|| t!("insight.many_to_many.title"));
            d.detail = message!("insight.many_to_many.detail");
            d.fix = message!("insight.many_to_many.fix");
            d.verify = message!("insight.many_to_many.verify");
            d
        })
        .collect()
}

fn is_eager_index_spool(node: &PlanNode) -> bool {
    node.kind == NodeKind::Spool && node.facts().index_spool == Some(PlanIndexSpool::Eager)
}

const MAX_SPOOL_KEYS: usize = 4;

pub(super) fn eager_spool(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    for n in cx.nodes.iter().filter(|n| is_eager_index_spool(n)) {
        let table = first_object(n);
        // The spool's keys as columns of the table: an optimizer value (Expr1003, computed below the spool) is no
        // column an index on the table could have.
        let keys: Vec<String> = filter_columns(n.seek_predicate.as_deref().unwrap_or(""))
            .into_iter()
            .take(MAX_SPOOL_KEYS)
            .filter(|k| is_column_operand(k))
            .collect();
        let include = output_columns(n);
        let rows = n.children.first().map_or(0.0, PlanNode::rows_out);
        let impact = cx.subtree(n);
        let mut d = Draft::new(MssqlPlanRule::EagerSpool.id(), InsightArea::Index, impact, vec![n.id]);
        d.index_subject_node = first_object_node(n).map(|subject| subject.id);
        d.floor = Severity::Medium;
        let (named, leaf) =
            (known(table.is_some()), first_object_leaf_label(n, cx.policy.grammar()).unwrap_or_default());
        d.title = recipe(|| t!("insight.eager_spool.title", named = named, table = &leaf));
        d.detail = if keys.is_empty() {
            message!(
                "insight.eager_spool.detail",
                n = rows,
                rows = MessageValue::Count(rows),
                named = MessageValue::keyword(named),
                table = &leaf
            )
        } else {
            message!(
                "insight.eager_spool.detail_keys",
                n = rows,
                rows = MessageValue::Count(rows),
                named = MessageValue::keyword(named),
                table = &leaf,
                keys = MessageValue::list(&keys)
            )
        };
        d.fix = if keys.is_empty() {
            message!("insight.eager_spool.fix_computed")
        } else {
            message!("insight.eager_spool.fix")
        };
        // Nothing to create on a table the plan doesn't name.
        if let Some(input) = relational_input_for_target(n, table.as_deref()) {
            d.fix = table_inputs::advice(input, &leaf);
            d.verify = message!("insight.relational_input.verify");
        } else {
            d.fix_sql = first_object_node(n).and_then(|node| {
                let keys = keys.iter().map(|key| SqlIdent::new(key.as_str())).collect::<Result<Vec<_>>>().ok()?;
                let include =
                    include.iter().map(|column| SqlIdent::new(column.as_str())).collect::<Result<Vec<_>>>().ok()?;
                index_sql_for_policy(*cx.policy, node.names.relation.as_ref()?, &keys, &include, None)
            });
            d.verify = message!("insight.eager_spool.verify");
        }
        out.push(d);
    }
    out
}

fn relational_input_for_target(
    node: &PlanNode,
    object: Option<&str>,
) -> Option<culprit_model::plan_facts::RelationalInputKind> {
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
        culprit_model::plan_facts::RelationalInputKind::Unknown
    })
}

pub fn original_indexed_view_input(primary: &PlanNode) -> bool {
    if primary.names.relation.as_ref().is_some() {
        return primary.facts().relation_kind == Some(culprit_model::PlanRelationKind::IndexedView);
    }
    let mut descendants = Vec::new();
    primary.walk(&mut descendants);
    let mut objects = descendants.into_iter().filter(|node| node.names.relation.as_ref().is_some());
    let Some(first) = objects.next() else { return false };
    first.facts().relation_kind == Some(culprit_model::PlanRelationKind::IndexedView)
        && objects.all(|node| {
            node.names.relation.as_ref() == first.names.relation.as_ref()
                && node.facts().relation_kind == Some(culprit_model::PlanRelationKind::IndexedView)
        })
}

pub(super) fn is_original_indexed_view(cx: &Cx<'_>, draft: &Draft) -> bool {
    if draft.area != InsightArea::Index || !cx.node_ids_unique {
        return false;
    }
    if let Some(subject) = draft.index_subject_node.and_then(|id| cx.node(id)) {
        return subject.facts().relation_kind == Some(culprit_model::PlanRelationKind::IndexedView);
    }
    if let Some(target) = draft.index_hint.as_ref().and_then(|hint| hint.target.as_ref()) {
        let mut owners = cx
            .nodes
            .iter()
            .filter(|node| node.names.relation.as_ref().is_some_and(|object| same_original_subject(object, target)))
            .peekable();
        return owners.peek().is_some()
            && owners.all(|node| node.facts().relation_kind == Some(culprit_model::PlanRelationKind::IndexedView));
    }
    draft.nodes.first().and_then(|id| cx.node(*id)).is_some_and(original_indexed_view_input)
}

pub(super) fn same_original_subject(
    object: &culprit_model::PlanRelationName,
    requested: &culprit_model::PlanRelationName,
) -> bool {
    let same = |left: &culprit_model::SqlIdent, right: &culprit_model::SqlIdent| {
        left.as_str().eq_ignore_ascii_case(right.as_str())
    };
    object.schema.as_ref().zip(requested.schema.as_ref()).is_some_and(|(left, right)| same(left, right))
        && same(&object.relation, &requested.relation)
        && match (&object.catalog, &requested.catalog) {
            (None, None) => true,
            (Some(left), Some(right)) => same(left, right),
            _ => false,
        }
}
