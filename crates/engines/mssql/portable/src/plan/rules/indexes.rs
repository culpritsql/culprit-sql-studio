use super::predicates::filter_columns;
use super::*;
use crate::plan::is_column_operand;
use culprit_model::SqlIdent;
use culprit_model::plan_facts::PlanIndexSpool;

pub(super) fn index_sql_for_policy(
    policy: PlanPolicy,
    table: &culprit_model::PlanRelationName,
    keys: &[culprit_model::SqlIdent],
    include: &[culprit_model::SqlIdent],
    kind: Option<&str>,
) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    let schema = table.schema.as_ref()?.as_str();
    let dialect = policy.dialect();
    let target = qualified_relation(dialect, table)?;
    // The catalog DDL path interprets trailing ASC/DESC as a sort direction. These are decoded
    // names, so quote complete components before invoking the dialect's statement-key path.
    let mut quoted = Vec::with_capacity(keys.len());
    for key in keys {
        quoted.push(dialect.quote(key.as_str()).ok()?);
    }
    let tokens = quoted.iter().map(String::as_str).collect::<Vec<_>>();
    let include = include
        .iter()
        .filter(|column| !keys.iter().any(|key| key.as_str().eq_ignore_ascii_case(column.as_str())))
        .map(|column| column.as_str().to_owned())
        .collect::<Vec<_>>();
    let name: String = std::iter::once(format!("IX_{}", table.relation.as_str()))
        .chain(keys.iter().map(|key| key.as_str().replace(' ', "")))
        .collect::<Vec<_>>()
        .join("_")
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_')
        .take(60)
        .collect();
    let name = if policy.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
    policy.table_dialect(kind).create_index_with_keys(
        &culprit_model::dialect::NewIndex {
            target: &target,
            unique: false,
            name: &name,
            keys: &[],
            include: &include,
            filter: None,
            online: culprit_model::dialect::Online::Unknown,
        },
        culprit_model::dialect::IndexKeys::Statement { keys: &tokens, table_schema: schema },
    )
}

pub(super) fn output_columns(n: &PlanNode) -> Vec<String> {
    n.facts()
        .output_columns
        .as_ref()
        .map(|list| list.iter().filter(|c| !c.is_empty() && !c.starts_with("Expr")).cloned().collect())
        .unwrap_or_default()
}

fn lookups(n: &PlanNode) -> f64 {
    n.act_executions.unwrap_or(n.est_executions).max(rows_out(n))
}

fn many_lookups(n: &PlanNode) -> bool {
    n.kind == NodeKind::Lookup && n.op.contains("Lookup") && lookups(n) >= MANY_RUNS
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
            .and_then(|p| p.children.first())
            .filter(|s| s.id != n.id && (s.names.index.is_some() || s.index.is_some()));
        let index = seek.and_then(|s| {
            s.names
                .index
                .as_ref()
                .map(|idx| culprit_model::plan::format_plan_ident_for_grammar(idx.as_str(), grammar))
                .or_else(|| s.index.clone())
        });
        let impact = cx.share(n) + cx.parent(n).filter(|p| p.kind == NodeKind::Join).map_or(0.0, |p| cx.share(p));
        let mut nodes = vec![n.id];
        nodes.extend(seek.map(|s| s.id));
        // The share only where the plan states one (`stated_share`).
        let together =
            cx.states_share(&nodes).then(|| t!("insight.key_lookups.together", share = format::percent(impact)));
        let mut d = Draft::new(MssqlPlanRule::KeyLookups.id(), InsightArea::Index, impact, nodes);
        // An estimated plan says how many lookups the optimizer expects, not how many a run made.
        let measured = n.act_executions.is_some() || n.act_rows.is_some();
        let (many, count) = (plural_n(runs), rows_text(runs));
        d.title = if measured {
            t!("insight.key_lookups.title.measured", n = many, count = count, table = &table)
        } else {
            t!("insight.key_lookups.title.estimated", n = many, count = count, table = &table)
        };
        let heap = n.op.starts_with("RID");
        let mut detail = vec![match (&index, cols.is_empty()) {
            (Some(ix), false) => t!(
                "insight.key_lookups.detail.index",
                index = ix,
                columns = format::list(&cols),
                table = &table,
                op = &n.op
            ),
            _ => t!("insight.key_lookups.detail.lookup", table = &table, op = &n.op),
        }];
        detail.extend(together);
        d.detail = detail.join(" ");
        // Said in words only: rebuilding the index needs its whole definition (key order, existing included columns,
        // uniqueness, filter, compression), which the plan doesn't carry.
        let (named, columns) = (known(!cols.is_empty()), format::list(&cols));
        let (indexed, index_name) = (known(index.is_some()), index.clone().unwrap_or_default());
        d.fix = match (&index, heap) {
            (_, true) => [
                t!("insight.key_lookups.fix.heap", table = &table),
                t!(
                    "insight.key_lookups.fix.heap_cover",
                    named = named,
                    columns = &columns,
                    indexed = indexed,
                    index = &index_name
                ),
            ]
            .join(" "),
            (Some(ix), false) => {
                t!("insight.key_lookups.fix.cover_index", named = named, columns = &columns, index = ix)
            }
            (None, false) => t!("insight.key_lookups.fix.cover", named = named, columns = &columns),
        };
        d.verify = t!("insight.key_lookups.verify", op = &n.op, indexed = indexed, index = &index_name);
        if let Some(parameterized) = parameters::LookupWork::from_plan(cx, n) {
            parameterized.enrich(&mut d);
        }
        out.push(d);
    }
    out
}

pub(super) fn missing_index_hint(cx: &Cx) -> Vec<Draft> {
    let policy = *cx.policy;
    // A key lookup on the same table with the same keys already proposes this index, with the columns it needs.
    let lookups: Vec<(String, Vec<String>)> = cx
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Lookup)
        .filter_map(|n| {
            let seek = cx.parent(n)?.children.first().filter(|s| s.id != n.id)?;
            let keys = filter_columns(&conditions(seek)).into_iter().map(|k| k.to_ascii_lowercase()).collect();
            Some((n.names.relation.as_ref()?.relation.as_str().to_ascii_lowercase(), keys))
        })
        .collect();
    let mut hints: Vec<_> = cx
        .plan
        .index_hints
        .iter()
        .filter(|h| {
            let keys: Vec<String> =
                h.equality.iter().chain(&h.inequality).map(|c| c.as_str().to_ascii_lowercase()).collect();
            !h.target.as_ref().is_some_and(|target| {
                lookups.iter().any(|(t, k)| t.eq_ignore_ascii_case(target.relation.as_str()) && *k == keys)
            })
        })
        .collect();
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
            d.title = t!(
                "insight.missing_index_hint.title",
                table = &table,
                keys = format::list(&keys),
                share = format::percent(h.impact_pct / 100.0)
            );
            let leaf = target.map_or_else(String::new, |name| {
                culprit_model::plan::format_plan_ident_for_grammar(name.relation.as_str(), grammar)
            });
            d.detail = match node {
                Some(n) => t!(
                    "insight.missing_index_hint.detail_read",
                    table = &table,
                    n = rows_read(n),
                    rows = format::count(rows_read(n)),
                    op = &n.op,
                    leaf = &leaf
                ),
                None => t!("insight.missing_index_hint.detail", table = &table, leaf = &leaf),
            };
            d.fix = if include.is_empty() {
                t!("insight.missing_index_hint.fix", keys = format::list(&keys))
            } else {
                t!(
                    "insight.missing_index_hint.fix_include",
                    keys = format::list(&keys),
                    include = format::list(&include)
                )
            };
            let keys = h.equality.iter().chain(&h.inequality).cloned().collect::<Vec<_>>();
            d.fix_sql = target.and_then(|table| index_sql_for_policy(policy, table, &keys, &h.include, None));
            d.verify = t!("insight.missing_index_hint.verify", table = &leaf);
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
            d.title = t!("insight.many_to_many.title");
            d.detail = t!("insight.many_to_many.detail");
            d.fix = t!("insight.many_to_many.fix");
            d.verify = t!("insight.many_to_many.verify");
            d
        })
        .collect()
}

fn is_eager_index_spool(node: &PlanNode) -> bool {
    node.kind == NodeKind::Spool && node.facts().index_spool == Some(PlanIndexSpool::Eager)
}

pub(super) fn eager_spool(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    for n in cx.nodes.iter().filter(|n| is_eager_index_spool(n)) {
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
        let (named, leaf) =
            (known(table.is_some()), first_object_leaf_label(n, cx.policy.grammar()).unwrap_or_default());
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
            d.fix_sql = first_object_node(n).and_then(|node| {
                let keys = keys.iter().map(|key| SqlIdent::new(key.as_str())).collect::<Result<Vec<_>>>().ok()?;
                let include =
                    include.iter().map(|column| SqlIdent::new(column.as_str())).collect::<Result<Vec<_>>>().ok()?;
                index_sql_for_policy(*cx.policy, node.names.relation.as_ref()?, &keys, &include, None)
            });
            d.verify = t!("insight.eager_spool.verify");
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
