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
            let table = n.object.clone().or_else(|| (n.op == "Filter").then(|| first_object(n)).flatten());
            let subject = table.clone().unwrap_or_else(|| n.op.clone());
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
                ) || p.op.contains("Hash");
            }
            let impact = (cx.subtree(n) + above).min(1.0);
            let mut d = Draft::new("misestimate", InsightArea::Statistics, impact, vec![n.id]);
            d.floor = if factor.abs() >= 100.0 { Severity::Medium } else { Severity::Low };
            if !consumers {
                // Nothing in this plan was sized from it; the statistics still decide other plans on the table.
                d.floor = Severity::Low;
                d.cap = Severity::Low;
            }
            let (many, count, from) = (plural_n(est), rows_text(est), table_leaf(&subject));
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
            let mysql_histograms = !cx.plan.facts().server_version.as_deref()
                .is_some_and(|v| !v.contains("MariaDB") && !culprit_core::version_at_least(v, [8, 0, 0]));
            let (fix, sql) = match (input, cx.engine(), &table) {
                (None, _, _) if parameters::access_mismatch(cx, n).is_some() => (parameters::access_advice(), None),
                // A copied command cannot refresh session-local inputs; unknown kinds cannot authorize it either.
                (Some(kind), _, _) => (relational_input_advice(kind, &table_leaf(&subject)), None),
                (None, _, _) if unclassified_cast => (t!("insight.misestimate.fix.below"), None),
                (None, Engine::Mssql, Some(t)) => (
                    if cols.len() >= 2 {
                        t!("insight.misestimate.fix.mssql_columns", table = table_leaf(t))
                    } else {
                        t!("insight.misestimate.fix.mssql", table = table_leaf(t))
                    },
                    Some(if cols.len() >= 2 {
                        format!("UPDATE STATISTICS {} WITH FULLSCAN;\nCREATE STATISTICS st_{}_{} ON {} ({});", cx.input.qualified(t), table_leaf(t).to_ascii_lowercase(), cols.join("_").to_ascii_lowercase(), cx.input.qualified(t), cols.iter().map(|c| cx.input.dialect().quote(c)).collect::<Vec<_>>().join(", "))
                    } else {
                        format!("UPDATE STATISTICS {} WITH FULLSCAN;", cx.input.qualified(t))
                    }),
                ),
                (None, Engine::Yugabyte, Some(t)) => (
                    t!("insight.misestimate.fix.yugabyte", table = table_leaf(t)),
                    cx.input.dialect().refresh_statistics(&cx.input.qualified(t)),
                ),
                (None, Engine::Postgres, Some(t)) => (
                    if cols.len() >= 2 {
                        t!("insight.misestimate.fix.postgres_columns", table = table_leaf(t))
                    } else if on_expression {
                        t!("insight.misestimate.fix.postgres_expression", table = table_leaf(t))
                    } else {
                        t!("insight.misestimate.fix.postgres", table = table_leaf(t))
                    },
                    if cols.len() >= 2 {
                        Some(format!("ANALYZE {};\nCREATE STATISTICS {}_{}_stats (dependencies, mcv) ON {} FROM {};\nANALYZE {};", cx.input.qualified(t), table_leaf(t).to_ascii_lowercase(), cols.join("_").to_ascii_lowercase(), cols.iter().map(|c| cx.input.dialect().quote(c)).collect::<Vec<_>>().join(", "), cx.input.qualified(t), cx.input.qualified(t)))
                    } else {
                        cx.input.dialect().refresh_statistics(&cx.input.qualified(t))
                    },
                ),
                // MariaDB collects histograms with its engine-independent statistics; MySQL has them from 8.0.
                (None, Engine::Mysql, Some(t)) if cx.mariadb() && !cols.is_empty() => (
                    t!("insight.misestimate.fix.mariadb_columns", table = table_leaf(t), columns = format::list(&cols)),
                    Some(format!("ANALYZE TABLE {} PERSISTENT FOR COLUMNS ({}) INDEXES ();", cx.input.qualified(t), cols.iter().map(|c| cx.input.dialect().quote(c)).collect::<Vec<_>>().join(", "))),
                ),
                (None, Engine::Mysql, Some(t)) if mysql_histograms && !cols.is_empty() => (
                    t!("insight.misestimate.fix.mysql_columns", table = table_leaf(t), columns = format::list(&cols)),
                    Some(format!("ANALYZE TABLE {} UPDATE HISTOGRAM ON {};", cx.input.qualified(t), cols.iter().map(|c| cx.input.dialect().quote(c)).collect::<Vec<_>>().join(", "))),
                ),
                (None, Engine::Mysql, Some(t)) => (
                    t!("insight.misestimate.fix.refresh", table = table_leaf(t)),
                    cx.input.dialect().refresh_statistics(&cx.input.qualified(t)),
                ),
                (None, Engine::Clickhouse, Some(_)) => (t!("core.engines.clickhouse.sort_key"), None),
                (None, Engine::Sqlite, Some(t)) => (
                    t!("insight.misestimate.fix.refresh", table = table_leaf(t)),
                    cx.input.dialect().refresh_statistics(&cx.input.qualified(t)),
                ),
                (None, _, None) => (t!("insight.misestimate.fix.below"), None),
            };
            d.fix = fix;
            if let Some(access) = &access {
                d.fix = format!("{} {}", access.investigation(), d.fix);
            }
            d.fix_sql = sql;
            d.verify = if input.is_some() { t!("insight.relational_input.verify") } else { t!("insight.misestimate.verify") };
            d
        })
        .collect()
}

pub(super) fn missing_statistics(cx: &Cx) -> Vec<Draft> {
    cx.nodes
        .iter()
        .filter_map(|n| missing_statistics_evidence(cx.input, n).map(|evidence| (*n, evidence)))
        .take(1)
        .map(|(n, evidence)| {
            let columns = evidence.columns();
            let mut d = Draft::new("missing-statistics", InsightArea::Statistics, cx.subtree(n), vec![n.id]);
            d.cap = Severity::Low;
            d.title = t!(
                "insight.missing_statistics.title",
                named = known(!columns.is_empty()),
                columns = columns.join(", ")
            );
            if matches!(evidence, MissingStatisticsEvidence::Portable) {
                return d;
            }
            d.detail = match keys_without_statistics(cx, n, columns) {
                Some(context) => stale_index_statistics_detail(&context, None),
                None => t!("insight.missing_statistics.detail"),
            };
            if let Some(kind) = relational_input_kind(n) {
                d.fix = relational_input_advice(kind, &what(n));
            } else {
                d.fix = t!("insight.missing_statistics.fix");
                d.fix_sql = Some("SELECT name, is_auto_create_stats_on, is_read_only\n  FROM sys.databases\n WHERE database_id = DB_ID();".into());
            }
            d.verify = t!("insight.missing_statistics.verify");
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
    use culprit_core::plan_facts::RelationalInputKind::*;
    if !n.warnings.contains(&PlanWarning::MissingStatistics) {
        return None;
    }
    let facts = n.facts();
    if let PlanInput::Resolved(view) = input {
        let evidence = culprit_core::PlanNodeFacts {
            columns_without_statistics: facts.columns_without_statistics.clone(),
            relational_input: facts.relational_input,
            ..Default::default()
        };
        let native_warning = !facts.columns_without_statistics.is_empty()
            || crate::view::require_showplan_fact_owner(view.id(), true).is_ok();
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

fn input_key(kind: culprit_core::plan_facts::RelationalInputKind) -> &'static str {
    use culprit_core::plan_facts::RelationalInputKind::*;
    match kind {
        TableValuedParameter => "tvp",
        LocalTableVariable => "local",
        TemporaryTable => "temporary",
        TableValuedFunction => "tvf",
        Unknown => "unknown",
    }
}

pub(super) fn relational_input_advice(kind: culprit_core::plan_facts::RelationalInputKind, table: &str) -> String {
    use culprit_core::plan_facts::RelationalInputKind::*;
    match kind {
        TableValuedParameter => t!("insight.misestimate.fix.tvp", table = table),
        LocalTableVariable => t!("insight.misestimate.fix.local_table_variable", table = table),
        TemporaryTable => t!("insight.misestimate.fix.temporary_table", table = table),
        TableValuedFunction => t!("insight.misestimate.fix.tvf", table = table),
        Unknown => t!("insight.misestimate.fix.unknown_relational_input", table = table),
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
pub fn stale_index_statistics(plan: &Plan) -> Option<StaleIndexStatistics> {
    stale_index_statistics_for(PlanInput::Saved(plan))
}

/// Read missing index-statistics evidence through the plan's admitted view.
pub fn stale_index_statistics_in(view: PlanView<'_>) -> Option<StaleIndexStatistics> {
    stale_index_statistics_for(PlanInput::Resolved(view))
}

fn stale_index_statistics_for(input: PlanInput<'_>) -> Option<StaleIndexStatistics> {
    let cx = Cx::from_input(input);
    let (n, evidence) =
        cx.nodes.iter().find_map(|n| missing_statistics_evidence(input, n).map(|evidence| (*n, evidence)))?;
    keys_without_statistics(&cx, n, evidence.columns())
}

fn keys_without_statistics(cx: &Cx, n: &PlanNode, columns: &[String]) -> Option<StaleIndexStatistics> {
    let table = n.object.clone()?;
    let columns: Vec<String> = columns.iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    if columns.is_empty() {
        return None;
    }
    let mut indexes = columns.iter().map(|c| index_seeked_on(cx, &table, c)).collect::<Option<Vec<_>>>()?;
    indexes.dedup();
    let leaf = table_leaf(&table);
    let table_rows = n.table_rows.or_else(|| {
        cx.nodes
            .iter()
            .filter(|m| m.object.as_deref().is_some_and(|o| table_leaf(o).eq_ignore_ascii_case(&leaf)))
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
fn index_seeked_on(cx: &Cx, table: &str, column: &str) -> Option<String> {
    let leaf = table_leaf(table);
    cx.nodes.iter().find_map(|n| {
        let same_table = n.object.as_deref().is_some_and(|o| table_leaf(o).eq_ignore_ascii_case(&leaf));
        let keyed = n.seek_predicate.as_deref().is_some_and(|seek| {
            top_level_and(seek)
                .into_iter()
                .any(|part| identifiers(part).first().is_some_and(|k| k.eq_ignore_ascii_case(column)))
        });
        n.index.as_deref().filter(|_| same_table && keyed).map(table_leaf)
    })
}

pub(super) fn index_ignored(cx: &Cx) -> Vec<Draft> {
    if cx.engine() != Engine::Mysql {
        return Vec::new();
    }
    let mut out = Vec::new();
    for n in cx.nodes.iter().filter(|n| n.op == "Table scan" && index_could_pay(cx, n)) {
        let keys = possible_keys_for_filter(cx, n);
        if keys.is_empty() {
            continue;
        }
        let kept = filter_keeps(cx, n).unwrap_or(1.0);
        let mut d = Draft::new("index-ignored", InsightArea::Statistics, cx.share(n), vec![n.id]);
        d.cap = Severity::Medium;
        d.title = t!("insight.index_ignored.title", keys = keys.join(", "), table = table_leaf(&what(n)));
        let (kept, rows, indexes) = (format::percent(kept), format::count(rows_read(n)), keys.len());
        d.detail = if n.act_rows.is_some() {
            t!("insight.index_ignored.detail_kept", kept = kept, rows = rows, indexes = indexes)
        } else {
            t!("insight.index_ignored.detail_expected", kept = kept, rows = rows, indexes = indexes)
        };
        d.fix = t!("insight.index_ignored.fix");
        d.fix_sql = n.object.as_ref().and_then(|t| cx.input.dialect().refresh_statistics(&cx.input.qualified(t)));
        d.verify = t!("insight.index_ignored.verify");
        out.push(d);
    }
    out
}
