//! Plan insights about indexes: lookups back to the table, scans that filter, the optimizer's index requests and
//! the indexes an engine builds for itself.

use super::*;
use culprit_model::i18n::recipe;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

fn index_sql_in(
    input: PlanInput<'_>,
    table: Option<&culprit_model::plan::PlanRelationName>,
    keys: &[String],
    include: &[String],
    kind: Option<&str>,
) -> Option<culprit_model::AdviceSql> {
    input.policy().index_advice(&table?.qualified_parts()?, keys, include, kind)
}

/// The filter a scan applies: its own, or MySQL EXPLAIN ANALYZE's Filter node above it.
pub(super) fn scan_filter_text(cx: &Cx, n: &PlanNode) -> Option<String> {
    n.predicate.clone().or_else(|| cx.parent(n).filter(|p| p.op == "Filter").and_then(|f| f.predicate.clone()))
}

pub(super) fn scan_filter(cx: &Cx) -> Vec<Draft> {
    let hinted: Vec<String> = cx
        .plan
        .index_hints
        .iter()
        .filter_map(|h| h.target.as_ref())
        .map(|name| name.relation.as_str().to_ascii_lowercase())
        .collect();
    let mut out = Vec::new();
    let policy = cx.input.policy();
    let grammar = policy.grammar();
    for n in cx.nodes.iter().filter(|n| index_could_pay(cx, n) || seek_filter_could_pay(cx, n)) {
        let Some(table) = actionable_object_for_grammar(policy, n) else { continue };
        let raw_leaf = node_table_leaf_raw(policy.plan, n).unwrap_or_else(|| table_leaf(&table));
        let leaf = node_table_label(policy, n).unwrap_or_else(|| table_leaf(&table));
        let Some(filter) = scan_filter_text(cx, n) else { continue };
        // SQL Server's own suggestion, a conversion, a function or a leading wildcard explain the scan better, and
        // MySQL's ignored index says why there's no seek: their rules say so.
        if hinted.contains(&raw_leaf.to_ascii_lowercase())
            || blocker(cx, n, &filter).is_some()
            || (n.kind == NodeKind::Scan && !possible_keys_for_filter(cx, n).is_empty())
        {
            continue;
        }
        // Only the conditions an index can seek on make the advice; a filter with none of them has no index to give.
        let filter_cols = seekable_columns(&filter);
        if filter_cols.is_empty() {
            continue;
        }
        let (cols, equality) = if let Some(seek) = n.seek_predicate.as_deref().filter(|_| n.kind == NodeKind::Seek) {
            let seek_cols = seekable_columns(seek);
            // A seek whose residual filter checks only columns already in the seek predicate isn't solved by adding
            // another column to the index.
            if seek_cols.is_empty()
                || filter_cols.iter().all(|fc| seek_cols.iter().any(|sc| sc.eq_ignore_ascii_case(fc)))
            {
                continue;
            }
            let combined = format!("{seek} AND {filter}");
            let (eq, _) = seekable_keys(&combined);
            (seekable_columns(&combined), eq)
        } else {
            let (eq, _) = seekable_keys(&filter);
            (filter_cols, eq)
        };
        if cols.is_empty() {
            continue;
        }
        let read = rows_read(n);
        let kept = read * filter_keeps(cx, n).unwrap_or(1.0);
        let impact = cx.share(n).max(cx.subtree(n) * 0.5);
        let mut d = Draft::new(PortablePlanRule::ScanFilter.id(), InsightArea::Index, impact, vec![n.id]);
        d.title = recipe(|| {
            t!(
                "insight.scan_filter.title",
                n = plural_n(read),
                count = rows_text(read),
                table = &table,
                kept = rows_text(kept)
            )
        });
        let estimated = n.act_rows.is_none();
        // What the statement's runs measured of the filter, where the analysis put it on the scan.
        let measured = estimated && n.facts().measured_kept_share.is_some();
        let (op, checked) = (&n.op, format::predicate(&filter));
        let mut detail = vec![if measured {
            message!("insight.scan_filter.detail.measured", op = op, filter = checked)
        } else if estimated {
            message!("insight.scan_filter.detail.planned", op = op, filter = checked)
        } else {
            message!("insight.scan_filter.detail.actual", op = op, filter = checked)
        }];
        detail.extend(cx.work_sentence(impact, &[n.id]));
        d.detail = Message::paragraph(detail);
        // What the catalog says the table has, where the snapshot marked it: an index that already starts with one of
        // these columns (or for a seek, covers all of them), or none.
        let has = table_indexes(n).and_then(|list| {
            let requires_sharding = cx.input.policy().requires_sharding_for_index_catalog();
            if requires_sharding && list.iter().any(|i| i.hash_columns.is_none()) {
                return None;
            }
            let mut list = list.into_iter().filter(|i| {
                i.hash_columns.as_ref().is_none_or(|hashes| {
                    hashes.iter().all(|hash| equality.iter().any(|c| c.eq_ignore_ascii_case(hash)))
                })
            });
            if n.kind == NodeKind::Seek {
                Some(
                    list.find(|i| {
                        let keys = &i.columns;
                        keys.len() >= cols.len()
                            && cols.iter().all(|c| keys[..cols.len()].iter().any(|k| k.eq_ignore_ascii_case(c)))
                    })
                    .map(|i| (i.name, i.columns)),
                )
            } else {
                Some(
                    list.find(|i| i.columns.first().is_some_and(|k| cols.iter().any(|c| c.eq_ignore_ascii_case(k))))
                        .map(|i| (i.name, i.columns)),
                )
            }
        });
        // Equality columns go in any order: the filter's isn't the data's. The SQL below takes the filter's order, and
        // the note says so rather than advise an order the SQL doesn't have.
        let order = if equality.len() >= 2 {
            vec![
                message!(
                    "insight.scan_filter.order.any",
                    columns = MessageValue::list(&equality),
                    first = &equality[0]
                ),
                message!(
                    "insight.scan_filter.order.instead",
                    pair = MessageValue::keyword(known(equality.len() == 2)),
                    second = &equality[1],
                    table = &leaf
                ),
            ]
        } else {
            Vec::new()
        };
        match has {
            Some(Some((index, keys))) => {
                let index = culprit_model::plan::format_plan_ident_for_grammar(&index, grammar);
                let key = culprit_model::plan::format_plan_ident_for_grammar(&keys[0], grammar);
                d.fix = message!("insight.scan_filter.fix.has_index", index = &index, key = &key, table = &leaf);
                d.fix_sql = n.advice_relation(cx.input.policy().plan).and_then(|name| name.qualified_parts()).and_then(
                    |parts| cx.input.dialect().refresh_statistics_advice(culprit_model::AdviceRelation::Parts(&parts)),
                );
            }
            Some(None) => {
                let starts_with =
                    if n.kind == NodeKind::Seek { MessageValue::list(&cols) } else { MessageValue::list_or(&cols) };
                let fix = message!(
                    "insight.scan_filter.fix.no_index",
                    table = &leaf,
                    starts_with = starts_with,
                    columns = MessageValue::list(&cols)
                );
                d.fix = Message::paragraph(std::iter::once(fix).chain(order).collect());
                d.fix_sql = index_sql_in(
                    cx.input,
                    n.advice_relation(cx.input.policy().plan),
                    &cols,
                    &[],
                    n.facts().table_kind.as_deref(),
                );
            }
            None => {
                let fix = message!("insight.scan_filter.fix.index", columns = MessageValue::list(&cols));
                d.fix = Message::paragraph(std::iter::once(fix).chain(order).collect());
                d.fix_sql = index_sql_in(
                    cx.input,
                    n.advice_relation(cx.input.policy().plan),
                    &cols,
                    &[],
                    n.facts().table_kind.as_deref(),
                );
            }
        }
        if let Some(input) = relational_input_kind(n) {
            let advice = statistics::relational_input_advice_message(input, &leaf);
            d.fix = advice;
            d.fix_sql = None;
            d.verify = message!("insight.relational_input.verify");
        } else {
            d.verify = message!("insight.scan_filter.verify", table = &leaf);
        }
        out.push(d);
    }
    out
}

pub(super) fn big_sort(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    // An actual plan with operator timings says what the sort took; its cost share was estimated for the rows the
    // optimizer expected, which can be many times the rows it sorted.
    let measured = culprit_model::plan::actual::self_times(cx.plan);
    let total_ms: f64 = measured.as_ref().map_or(0.0, |t| t.values().sum());
    for n in cx.nodes.iter().filter(|n| n.kind == NodeKind::Sort) {
        if n.warnings.contains(&PlanWarning::Spill) || n.facts().temporary_table.is_some() {
            continue; // spill and temp-table-sort say more
        }
        // Rows expected from a scan planned on a default guess (a parameter compared by range in a generic plan), or a
        // sort run once per row of one, are the guess, not the data: no row count to state, nor a share of the work
        // built on it, until a run measures them.
        if n.act_rows.is_none() && cx.guessed.contains(&n.id) {
            continue;
        }
        let rows = n.children.first().map_or(rows_out(n), rows_out).max(rows_out(n));
        let share = match &measured {
            Some(times) if total_ms > 0.0 => times.get(&n.id).map_or(0.0, |ms| (ms / total_ms).min(1.0)),
            _ => cx.share(n),
        };
        if share < 0.2 || rows < 50_000.0 {
            continue;
        }
        let mut d = Draft::new(PortablePlanRule::BigSort.id(), InsightArea::Index, share, vec![n.id]);
        d.title = if cx.states_share(&[n.id]) {
            recipe(|| {
                t!(
                    "insight.big_sort.title_share",
                    n = rows,
                    count = format::count(rows),
                    share = format::percent(share)
                )
            })
        } else {
            recipe(|| t!("insight.big_sort.title", n = rows, count = format::count(rows)))
        };
        let key =
            n.detail.as_deref().and_then(|d| d.split(" · ").find(|p| p.starts_with("sort key")).map(str::to_string));
        d.detail = match key {
            Some(key) => message!("insight.big_sort.detail_key", key = key),
            None => message!("insight.big_sort.detail"),
        };
        d.fix = message!("insight.big_sort.fix");
        d.verify = message!("insight.big_sort.verify");
        out.push(d);
    }
    out
}
