//! Plan insights about the optimizer's estimates: missing or stale statistics, and steps whose rows were far from
//! the estimate.

use super::*;

pub(super) fn misestimate(cx: &Cx) -> Vec<Draft> {
    if !cx.node_ids_unique {
        return Vec::new();
    }
    let mut concerns = output_misestimates(cx);
    concerns.extend(relational_inputs::access_misestimates(cx, &concerns));
    concerns
}

fn output_misestimates(cx: &Cx) -> Vec<Draft> {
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
        let w = |n: &PlanNode| found[&n.id].abs() * rows_out(n).max(n.est_rows_for_runs()).log10().max(1.0);
        w(b).total_cmp(&w(a))
    });
    causes
        .into_iter()
        .take(2)
        .map(|n| {
            let factor = found[&n.id];
            let est = n.est_rows_for_runs();
            let act = rows_out(n);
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
            let mut d = Draft::new(PortablePlanRule::Misestimate.id(), InsightArea::Statistics, impact, vec![n.id]);
            d.floor = if factor.abs() >= 100.0 { Severity::Medium } else { Severity::Low };
            if !consumers {
                // Nothing in this plan was sized from it; the statistics still decide other plans on the table.
                d.floor = Severity::Low;
                d.cap = Severity::Low;
            }
            let (many, count, from) = (plural_n(est), rows_text(est), &subject_leaf);
            let (got, times) = (rows_text(act), rows_text(factor.abs()));
            d.title = if factor >= 0.0 {
                t!("insight.misestimate.title_more", n = many, count = count, table = from, got = got, factor = times)
            } else {
                t!("insight.misestimate.title_fewer", n = many, count = count, table = from, got = got, factor = times)
            };
            let cond = conditions(n);
            // Multi-column statistics only describe plain columns; a filter on an expression (id % 4, lower(x)) needs
            // expression statistics instead, so the advice changes.
            let wrapping = column_wrapping(&cond, cx.date_cast_index_use);
            let on_expression = cond.split([' ', '(', ')']).any(|t| matches!(t, "%" | "+" | "-" | "*" | "/"))
                || matches!(wrapping, Ok(Some(_)));
            let unclassified_cast = wrapping.is_err() && !on_expression;
            let cols: Vec<String> = if on_expression || unclassified_cast { Vec::new() } else { filter_columns(&cond) };
            let input = relational_input_kind(n);
            let access = input.and_then(|_| relational_inputs::AccessComparison::from_node(cx, n));
            let mut detail = vec![if let Some(input) = input {
                t!("insight.misestimate.detail.relational_input", kind = input_key(input))
            } else if !consumers {
                t!("insight.misestimate.detail.unused")
            } else if spill_above {
                t!("insight.misestimate.detail.planned_spilled")
            } else {
                t!("insight.misestimate.detail.planned")
            }];
            if let Some(access) = &access {
                detail.push(access.detail());
                detail.extend(access.root_output_detail(cx, n));
            }
            if input.is_none() && cols.len() >= 2 {
                detail.push(t!("insight.misestimate.detail.correlated", columns = format::list(&cols)));
            } else if input.is_none() && on_expression {
                detail.push(t!("insight.misestimate.detail.expression"));
            }
            d.detail = detail.join(" ");
            let target = n.advice_relation(cx.input.policy().plan).or_else(|| {
                (n.op == "Filter")
                    .then(|| first_object_node(n).and_then(|node| node.advice_relation(cx.input.policy().plan)))
                    .flatten()
            });
            let (fix, fix_message, sql) = match (input, target) {
                (None, _) if parameters::access_mismatch(cx, n).is_some() => (parameters::access_advice(), None, None),
                (Some(kind), _) => {
                    let advice = relational_input_advice_message(kind, &subject_leaf);
                    let message = match access.as_ref().map(relational_inputs::AccessComparison::investigation_message)
                    {
                        Some(investigation) => {
                            culprit_model::i18n::Message::paragraph(vec![investigation, advice.clone()])
                        }
                        None => advice.clone(),
                    };
                    (advice.render(), Some(message), None)
                }
                (None, Some(target)) if !unclassified_cast => {
                    let qualified = target.qualified_parts();
                    let columns = cols
                        .iter()
                        .map(|column| culprit_model::SqlIdent::new(column.as_str()))
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap_or_default();
                    let facts = cx.plan.facts();
                    let (fix, sql) = cx.input.policy().statistics_advice(culprit_model::StatisticsAdviceInput {
                        dialect: cx.input.dialect(),
                        grammar: cx.input.policy().grammar(),
                        table_leaf: target.relation.as_str(),
                        target: qualified.as_deref().map(culprit_model::AdviceRelation::Parts),
                        columns: &columns,
                        on_expression,
                        flavor: facts.flavor.as_deref(),
                        server_version: facts.server_version.as_deref(),
                    });
                    (fix, None, sql)
                }
                (None, _) => (t!("insight.misestimate.fix.below"), None, None),
            };
            d.fix = fix;
            d.fix_message = fix_message;
            if let Some(access) = &access {
                d.fix = format!("{} {}", access.investigation(), d.fix);
            }
            d.fix_sql = sql;
            d.verify =
                if input.is_some() { t!("insight.relational_input.verify") } else { t!("insight.misestimate.verify") };
            d
        })
        .collect()
}

enum MissingStatisticsEvidence<'a> {
    Native(&'a [String]),
    Portable,
}

impl<'a> MissingStatisticsEvidence<'a> {
    fn columns(&self) -> &'a [String] {
        match self {
            Self::Native(columns) => columns,
            Self::Portable => &[],
        }
    }
}

/// Admit the warning's operands before either advice route interprets them.
fn missing_statistics_evidence<'a>(input: PlanInput<'_>, n: &'a PlanNode) -> Option<MissingStatisticsEvidence<'a>> {
    use culprit_model::plan::RelationalInputKind::*;
    if !n.warnings.contains(&PlanWarning::MissingStatistics) {
        return None;
    }
    let facts = n.facts();
    {
        let evidence = culprit_model::plan::PlanNodeFacts {
            columns_without_statistics: facts.columns_without_statistics.clone(),
            relational_input: facts.relational_input,
            ..Default::default()
        };
        let native_warning = !facts.columns_without_statistics.is_empty();
        if !owns_native_evidence(input, &evidence) || !native_warning {
            return Some(MissingStatisticsEvidence::Portable);
        }
    }
    // Recognized inputs without column statistics are a different case.
    if matches!(relational_input_kind(n), Some(LocalTableVariable | TableValuedParameter)) {
        return None;
    }
    Some(MissingStatisticsEvidence::Native(&facts.columns_without_statistics))
}

fn input_key(kind: culprit_model::plan::RelationalInputKind) -> &'static str {
    use culprit_model::plan::RelationalInputKind::*;
    match kind {
        TableValuedParameter => "tvp",
        LocalTableVariable => "local",
        TemporaryTable => "temporary",
        TableValuedFunction => "tvf",
        Unknown => "unknown",
    }
}

pub(super) fn relational_input_advice(kind: culprit_model::plan::RelationalInputKind, table: &str) -> String {
    relational_input_advice_message(kind, table).render()
}

pub(super) fn relational_input_advice_message(
    kind: culprit_model::plan::RelationalInputKind,
    table: &str,
) -> culprit_model::i18n::Message {
    use culprit_model::plan::RelationalInputKind::*;
    match kind {
        TableValuedParameter => culprit_model::message!("insight.misestimate.fix.tvp", table = table),
        LocalTableVariable => culprit_model::message!("insight.misestimate.fix.local_table_variable", table = table),
        TemporaryTable => culprit_model::message!("insight.misestimate.fix.temporary_table", table = table),
        TableValuedFunction => culprit_model::message!("insight.misestimate.fix.tvf", table = table),
        Unknown => culprit_model::message!("insight.misestimate.fix.unknown_relational_input", table = table),
    }
}

/// Seek-key context for ColumnsWithNoStatistics. The legacy name does not imply a current staleness verdict: a
/// composite index has a histogram only on its first key, and a saved warning describes compilation time.
#[derive(Clone, Debug, PartialEq)]
pub struct StaleIndexStatistics {
    /// The table, as the plan names it (`app.support_escalations`).
    pub table: String,
    /// The columns SQL Server named.
    pub columns: Vec<String>,
    /// The indexes they are keys of.
    pub indexes: Vec<String>,
    /// The rows the table held when the plan was compiled (SQL Server's TableCardinality), where the plan says.
    pub table_rows: Option<f64>,
}

/// The index keys a plan warns have no statistics, if every column it names is one (see [`StaleIndexStatistics`]).
/// Read missing index-statistics evidence through the plan's admitted view.
pub fn stale_index_statistics_in(view: PlanInput<'_>) -> Option<StaleIndexStatistics> {
    stale_index_statistics_for(view)
}

fn stale_index_statistics_for(input: PlanInput<'_>) -> Option<StaleIndexStatistics> {
    let cx = Cx::from_input(input);
    let (n, evidence) =
        cx.nodes.iter().find_map(|n| missing_statistics_evidence(input, n).map(|evidence| (*n, evidence)))?;
    keys_without_statistics(&cx, n, evidence.columns())
}

fn keys_without_statistics(cx: &Cx, n: &PlanNode, columns: &[String]) -> Option<StaleIndexStatistics> {
    let policy = cx.input.policy();
    let table = actionable_object_for_grammar(policy, n)?;
    let raw_leaf = node_table_leaf_raw(policy.plan, n).unwrap_or_else(|| table_leaf(&table));
    let raw_columns: Vec<String> = columns.iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    if raw_columns.is_empty() {
        return None;
    }
    let mut indexes = raw_columns.iter().map(|c| index_seeked_on(cx, &raw_leaf, c)).collect::<Option<Vec<_>>>()?;
    indexes.dedup();
    let columns: Vec<String> =
        raw_columns.iter().map(|c| culprit_model::plan::format_plan_ident_for_grammar(c, policy.grammar())).collect();
    let table_rows = n.table_rows.or_else(|| {
        cx.nodes
            .iter()
            .filter(|m| node_table_leaf_raw(policy.plan, m).is_some_and(|o| o.eq_ignore_ascii_case(&raw_leaf)))
            .find_map(|m| m.table_rows)
    });
    Some(StaleIndexStatistics { table, columns, indexes, table_rows })
}

/// Context for a compilation-time warning. A seek key proves an index exists, not that this column leads its
/// histogram, that its statistics were stale then, or that any current statistics need updating.
pub fn stale_index_statistics_detail(s: &StaleIndexStatistics, catalog: Option<&str>) -> String {
    let mut detail = vec![t!(
        "insight.missing_statistics.seek_keys",
        columns = format::list(&s.columns),
        indexes = format::list(&s.indexes)
    )];
    detail.extend(catalog.map(|said| t!("insight.missing_statistics.catalog", said = said.trim_end_matches('.'))));
    detail.join(" ")
}

/// The index of `table` the plan seeks on `column`, which makes the column that index's key. SQL Server writes each of a
/// seek's conditions key first: `[id] = [db].[app].[orders].[id]`.
fn index_seeked_on(cx: &Cx, leaf: &str, column: &str) -> Option<String> {
    let grammar = cx.input.policy().grammar();
    cx.nodes.iter().find_map(|n| {
        let same_table = node_table_leaf_raw(cx.input.policy().plan, n).is_some_and(|o| o.eq_ignore_ascii_case(leaf));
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
