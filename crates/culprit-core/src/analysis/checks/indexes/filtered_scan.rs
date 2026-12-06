//! The `filtered-scan` check: Heavy queries whose plan reads a large table in full and keeps only the rows matching a filter that no index supports.

use super::{
    Capability, Category, CheckInfo, Finding, Fix, IndexCatalogRows, IndexStat, IndexWriteCost, NodeKind, QueryStat,
    Severity, Snapshot, app_queries_in, check_query_plan, diagnosis, index_write_cost, large_includes_in, lower_set,
    predicate_columns, query_impact, severity_for_time_of, supports_online_index_in, widen_fix_in,
};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::filtered_scan as portable;
use culprit_model::catalog::IndexStat as PortableIndex;
use culprit_model::t;
use culprit_model::workload::QueryStat as PortableQuery;

const ID: &str = "filtered-scan";

fn declared_id() -> culprit_model::CheckId {
    culprit_model::CheckId::parse(ID).expect("declared check ID")
}

pub fn filtered_scan_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = portable::declaration(declared_id());
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        category: Category::Indexes,
        title: t!("check.filtered_scan.info.title"),
        description: t!("check.filtered_scan.info.description"),
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::QueryPlans],
    }
}

check!(
    FilteredScanCheck: filtered_scan_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Query(crate::analysis::evidence::QueryMeasure::Plans)],
);

pub(crate) type ScanGroup<'a> = culprit_checks::indexes::filter_groups::ScanGroup<'a, QueryStat>;

/// The filtered-scan findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn filtered_scan(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        super::diagnosis::run_registered(
            ID,
            snapshot,
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Full scans of large tables that keep only rows matching a filter no index leads with, grouped by table and keys.
#[cfg(test)]
pub(crate) fn scan_groups(snapshot: &Snapshot) -> Vec<ScanGroup<'_>> {
    let roster = culprit_portable_roster::builtin_roster();
    let access = crate::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    scan_groups_in(snapshot, access, Some(crate::CheckEngines::Admitted(&roster).plans()))
}

pub(crate) fn scan_groups_in<'s>(
    snapshot: &'s Snapshot,
    access: crate::EngineAccess,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<ScanGroup<'s>> {
    scan_groups_for(snapshot, access, app_queries_in(snapshot, access), plans)
}

fn scan_groups_for<'s>(
    snapshot: &'s Snapshot,
    access: crate::EngineAccess,
    queries: impl Iterator<Item = &'s QueryStat>,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<ScanGroup<'s>> {
    use culprit_checks::indexes::filter_groups::{self, PlanReading};
    let reading = queries.filter_map(|query| {
        let plan = check_query_plan(query, plans)?.wire().portable();
        let share = query_impact(snapshot, &[query])?.share;
        Some(PlanReading { query, plan, share })
    });
    let profile = access.profile();
    filter_groups::select(
        reading,
        profile.statement_metrics().reads == crate::ReadUnit::RowsExamined,
        &FilterMeasurements { snapshot, access },
    )
}

struct FilterMeasurements<'a> {
    snapshot: &'a Snapshot,
    access: crate::EngineAccess,
}

impl culprit_checks::indexes::filter_groups::Measurements<QueryStat> for FilterMeasurements<'_> {
    fn query_id<'a>(&self, query: &'a QueryStat) -> &'a str {
        &query.id
    }
    fn original_indexed_view_input(&self, node: &crate::PlanNode) -> bool {
        culprit_plans::insights::original_indexed_view_input(node)
    }
    fn scan_target(&self, node: &crate::PlanNode) -> Option<(String, String)> {
        plan_target(self.snapshot, node)
    }
    fn permits_table(&self, schema: &str, table: &str) -> bool {
        crate::native_spec(self.access.resolved()).permits_table_index_advice(self.snapshot, schema, table)
    }
    fn scan_rows(&self, node: &crate::PlanNode, schema: &str, table: &str) -> Option<f64> {
        scan_rows(self.snapshot, node, schema, table)
    }
    fn measured_keeps_few(&self, query: &QueryStat, rows: f64) -> Option<bool> {
        measured_keeps_few(self.access.profile(), query, rows)
    }
    fn predicate_columns(&self, predicate: &str) -> culprit_checks::indexes::filter_groups::PredicateColumns {
        let columns = predicate_columns(predicate);
        culprit_checks::indexes::filter_groups::PredicateColumns { equality: columns.equality, range: columns.range }
    }
    fn existing_leading_index(&self, schema: &str, table: &str, equality: &[String], keys: &[String]) -> bool {
        leading_index_exists(self.snapshot, schema, table, equality, keys)
    }
}

/// Rows a plan's scan reads. A scan of a filtered index reads only that index's rows, which the plan's estimate of
/// rows read gives; its table cardinality is the whole table's, and would make a scan of an empty filtered index (a
/// queue's "pending" rows, say) look like a read of every row. Any other scan is taken at the table's size: under a
/// TOP, the estimate of rows read assumes matches come early, which is exactly when a costly scan would hide.
pub(crate) fn scan_rows(snapshot: &Snapshot, node: &crate::PlanNode, schema: &str, table: &str) -> Option<f64> {
    if node.kind == crate::NodeKind::Seek {
        return node.rows_read.map(|read| read / node.runs());
    }
    let filtered = node.index.as_deref().is_some_and(|index| {
        let name = index.trim_matches(['[', ']', '"']);
        snapshot.indexes.iter().any(|i| {
            i.schema.eq_ignore_ascii_case(schema)
                && i.table.eq_ignore_ascii_case(table)
                && i.name.eq_ignore_ascii_case(name)
                && i.filter.is_some()
        })
    });
    // Per scan, as the table's size below is: callers count the scans. `rows_read` is already over all of them.
    if filtered {
        return node.rows_read.map(|read| read / node.runs());
    }
    node.table_rows.or_else(|| snapshot.table(schema, table).and_then(|t| t.rows))
}

/// MySQL and MariaDB count rows examined and rows returned per statement. A statement that examines most of the
/// table on every run and returns under a tenth of it filters after reading, whatever the optimizer estimated (MariaDB
/// assumes a condition keeps every row when the column has no statistics). Rows returned measure what the filter kept
/// only when the statement returns every row it keeps (see [`returns_every_kept_row`]): `SELECT COUNT(*) … WHERE
/// created_at > ?` returns one row however many the filter keeps, so there the plan's own estimate decides.
/// `None` where the runs can't say: another engine, or a statement whose rows returned don't measure its filter.
fn measured_keeps_few(profile: &crate::Profile, q: &QueryStat, table_rows: f64) -> Option<bool> {
    let grammar = profile.grammar();
    if profile.statement_metrics().reads != crate::ReadUnit::RowsExamined
        || q.executions <= 0.0
        || !returns_every_kept_row(&q.text, grammar)
    {
        return None;
    }
    let examined = q.logical_reads.map(|r| r / q.executions).unwrap_or(0.0);
    let returned = q.rows.map(|r| r / q.executions)?;
    // These totals group runs whose LIMIT values can differ. A literal in a sample or its captured plan establishes
    // no common limit for them, so returned rows cannot establish the filter's selectivity under a LIMIT.
    if crate::sql::has_limit_for_grammar(&q.text, grammar) {
        return None;
    }
    (examined >= table_rows * 0.5).then_some(returned <= table_rows * crate::INDEX_KEEPS_AT_MOST)
}

/// Put what the runs measured of each scan's filter on the scan itself ([`culprit_core::plan::MEASURED_KEPT`]), where
/// they can say ([`measured_keeps_few`]): the share of the rows examined that the runs returned. The plan's own rules
/// then judge the scan by it, as `filtered-scan` does, so a scan this check names is never one its plan's viewer is
/// silent about (MySQL's fixed `filtered` guess says nothing; the runs do). A prepare step: it adds what the runs
/// measured, and changes nothing a plan estimated.
pub fn mark_measured_kept(snapshot: &mut Snapshot, engine: crate::EngineAccess) {
    if engine.profile().statement_metrics().reads != crate::ReadUnit::RowsExamined {
        return;
    }
    // A prepared snapshot analyzed again carries the annotation its earlier analysis made. Re-establish it from today's
    // evidence rules, including withdrawing it when a sample LIMIT never described all of the statement's runs.
    fn clear(node: &mut crate::PlanNode) {
        node.facts_mut().measured_kept_share = None;
        node.props.remove(crate::plan::MEASURED_KEPT);
        node.children.iter_mut().for_each(clear);
    }
    for plan in snapshot.workload.iter_mut().flat_map(|w| &mut w.queries).filter_map(|q| q.plan.as_mut()) {
        plan.edit_portable(|plan| {
            clear(&mut plan.root);
            Ok(())
        })
        .expect("clearing measured selectivity preserves the paired plan");
    }
    let mut marks: Vec<(String, u32, f64)> = Vec::new();
    for q in snapshot.queries() {
        let Some(plan) = &q.plan else { continue };
        let scans: Vec<&crate::PlanNode> = plan
            .nodes()
            .into_iter()
            .filter(|n| n.kind == crate::NodeKind::Scan && n.names.relation.is_some())
            .collect();
        // One table read whole: rows returned measure that scan's filter only then.
        let [scan] = scans.as_slice() else { continue };
        if scan.act_rows.is_some() || scan.predicate.is_none() {
            continue;
        }
        let Some((schema, table)) = plan_target(snapshot, scan) else { continue };
        let Some(rows) = scan_rows(snapshot, scan, &schema, &table) else { continue };
        if measured_keeps_few(engine.profile(), q, rows).is_none() {
            continue;
        }
        let (Some(examined), Some(returned)) = (q.reads_per_execution(), q.rows_per_execution()) else { continue };
        marks.push((q.id.clone(), scan.id, (returned / examined.max(1.0)).clamp(0.0, 1.0)));
    }
    let Some(workload) = snapshot.workload.as_mut() else { return };
    for (id, node, kept) in marks {
        let Some(plan) = workload.queries.iter_mut().find(|q| q.id == id).and_then(|q| q.plan.as_mut()) else {
            continue;
        };
        fn mark(n: &mut crate::PlanNode, id: u32, kept: f64) {
            if n.id == id {
                n.facts_mut().measured_kept_share = Some(kept);
                n.props.insert(crate::plan::MEASURED_KEPT.into(), kept.to_string());
            }
            n.children.iter_mut().for_each(|c| mark(c, id, kept));
        }
        plan.edit_portable(|plan| {
            mark(&mut plan.root, node, kept);
            Ok(())
        })
        .expect("recording measured selectivity preserves the paired plan");
    }
}

/// Whether a statement returns every row its filter keeps, so that rows returned measure the filter: a SELECT from one
/// table, without aggregates, GROUP BY, DISTINCT, TOP or FETCH, HAVING, a set operation or a subquery. Any of those
/// returns fewer rows than the filter keeps, and a join can return fewer or more. A LIMIT prevents the statement's
/// returned-row totals from measuring its filter ([`measured_keeps_few`]).
fn returns_every_kept_row(text: &str, grammar: &crate::dialect::GrammarProfile) -> bool {
    const AGGREGATES: [&str; 14] = [
        "COUNT",
        "SUM",
        "AVG",
        "MIN",
        "MAX",
        "GROUP_CONCAT",
        "JSON_ARRAYAGG",
        "JSON_OBJECTAGG",
        "STD",
        "STDDEV",
        "STDDEV_POP",
        "STDDEV_SAMP",
        "VARIANCE",
        "BIT_OR",
    ];
    let plain = text.replace(['`', '"', '[', ']'], "").to_ascii_uppercase();
    let words: Vec<&str> =
        plain.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
    let calls = |name: &str| {
        plain.match_indices(name).any(|(at, _)| {
            let before = plain[..at].chars().next_back();
            let after = plain[at + name.len()..].trim_start();
            !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') && after.starts_with('(')
        })
    };
    words.first() == Some(&"SELECT")
        && words.iter().filter(|w| **w == "SELECT").count() == 1
        && !words.iter().any(|w| {
            matches!(*w, "GROUP" | "DISTINCT" | "TOP" | "FETCH" | "HAVING" | "UNION" | "INTERSECT" | "EXCEPT" | "JOIN")
        })
        && !AGGREGATES.iter().any(|a| calls(a))
        && crate::sql::tables_in_for_grammar(text, grammar).len() == 1
}

pub(crate) fn plan_target(snapshot: &Snapshot, node: &crate::PlanNode) -> Option<(String, String)> {
    relation_target(snapshot, culprit_plans::insights::actionable_relation(node)?)
}

pub(crate) fn relation_target(snapshot: &Snapshot, name: &crate::PlanRelationName) -> Option<(String, String)> {
    if name.catalog.as_ref().is_some_and(|catalog| catalog.as_str() != snapshot.server.database) {
        return None;
    }
    Some((name.schema.as_ref()?.as_str().to_owned(), name.relation.as_str().to_owned()))
}

/// A disabled index that would lead with the scan's columns ([`leading_index`]'s rule): the fix is to bring it back,
/// not to build its twin.
pub(crate) fn disabled_leading_index<'a, Q>(
    snapshot: &'a Snapshot,
    g: &culprit_checks::indexes::filter_groups::ScanGroup<'_, Q>,
) -> Option<&'a IndexStat> {
    let cols = predicate_columns(&g.predicate);
    let wanted: &[String] = if g.keys.len() > cols.equality.len() + cols.range.len().min(1) {
        &g.keys
    } else if cols.equality.is_empty() {
        g.keys.get(..1)?
    } else {
        &cols.equality
    };
    snapshot.indexes.iter().find(|i| {
        let existing = i.key_names();
        i.schema.eq_ignore_ascii_case(&g.schema)
            && i.can_seek(&cols.equality)
            && i.table.eq_ignore_ascii_case(&g.table)
            && i.is_disabled
            && existing.len() >= wanted.len()
            && lower_set(&existing[..wanted.len()].iter().map(|s| s.to_string()).collect::<Vec<_>>())
                == lower_set(wanted)
    })
}

/// An index already leads with the equality columns: the scan has another cause (type mismatch, function on the column, stale stats).
pub(super) fn leading_index_exists(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    equality: &[String],
    keys: &[String],
) -> bool {
    leading_index(snapshot, schema, table, equality, keys).is_some()
}

/// The index that leads with the equality columns (or, without any, with the first key), in any order.
pub(crate) fn leading_index<'a>(
    snapshot: &'a Snapshot,
    schema: &str,
    table: &str,
    equality: &[String],
    keys: &[String],
) -> Option<&'a IndexStat> {
    let wanted = if equality.is_empty() { keys.get(..1)? } else { equality };
    snapshot.indexes.iter().find(|i| {
        let existing = i.key_names();
        i.schema.eq_ignore_ascii_case(schema)
            && i.can_seek(equality)
            && i.table.eq_ignore_ascii_case(table)
            && !i.is_disabled
            && existing.len() >= wanted.len()
            && lower_set(&existing[..wanted.len()].iter().map(|s| s.to_string()).collect::<Vec<_>>())
                == lower_set(wanted)
    })
}

pub(crate) fn filtered_scan_finding_id(group: &ScanGroup<'_>) -> Option<crate::FindingId> {
    let table = format!("{}.{}", group.schema, group.table);
    crate::FindingId::new(&declared_id(), &super::diagnosis::index_columns_subject_key(&table, &group.keys)).ok()
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>) -> crate::Result<Vec<Finding>> {
    let check = bind_filtered(source, scan.base());
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind_filtered<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a crate::SnapshotBase,
) -> portable::FilteredCheck<'a, impl portable::Measurements<'a>> {
    let snapshot = source.wire();
    let access = crate::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    portable::FilteredCheck::bind(base, PreparedFilter { snapshot, access, plans, base }, declared_id())
}

type PortableGroup<'a> = culprit_checks::indexes::filter_groups::ScanGroup<'a, PortableQuery>;

struct PreparedFilter<'a> {
    snapshot: &'a Snapshot,
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'a>,
    base: &'a crate::SnapshotBase,
}

impl<'a> PreparedFilter<'a> {
    fn native_query(&self, query: &PortableQuery) -> Option<&'a QueryStat> {
        let position = self.base.queries().iter().position(|row| std::ptr::eq(row, query))?;
        self.snapshot.queries().get(position)
    }

    fn native_queries(&self, queries: &[&PortableQuery]) -> Option<Vec<&'a QueryStat>> {
        queries.iter().map(|query| self.native_query(query)).collect()
    }
}

impl<'a> portable::Measurements<'a> for PreparedFilter<'a> {
    fn groups(&self) -> Vec<PortableGroup<'a>> {
        scan_groups_in(self.snapshot, self.access, Some(self.plans))
            .into_iter()
            .filter_map(|group| {
                let queries = group
                    .queries
                    .into_iter()
                    .map(|(query, node)| {
                        let position = self.snapshot.queries().iter().position(|row| std::ptr::eq(row, query))?;
                        Some((self.base.queries().get(position)?, node))
                    })
                    .collect::<Option<_>>()?;
                Some(PortableGroup {
                    schema: group.schema,
                    table: group.table,
                    keys: group.keys,
                    predicate: group.predicate,
                    rows: group.rows,
                    queries,
                })
            })
            .collect()
    }

    fn plan(&self, query: &PortableQuery) -> Option<&'a culprit_model::plan::PortablePlan> {
        Some(check_query_plan(self.native_query(query)?, Some(self.plans))?.wire().portable())
    }

    fn impact(&self, queries: &[&PortableQuery]) -> Option<portable::QueryImpact> {
        let impact = query_impact(self.snapshot, &self.native_queries(queries)?)?;
        Some(portable::QueryImpact { share: impact.share, per_day_ms: impact.per_day_ms })
    }

    fn severity(&self, queries: &[&PortableQuery], time_ms: f64, share: f64) -> Severity {
        self.native_queries(queries)
            .map_or(Severity::Low, |queries| severity_for_time_of(self.snapshot, &queries, time_ms, share))
    }

    fn history(&self, query: &PortableQuery) -> bool {
        self.native_query(query).is_some_and(|query| crate::analysis::query_is_history(self.snapshot, query))
    }

    fn disabled(&self, group: &PortableGroup<'_>) -> Option<&'a PortableIndex> {
        let row = disabled_leading_index(self.snapshot, group)?;
        let position = self.snapshot.indexes.iter().position(|index| std::ptr::eq(row, index))?;
        self.base.fields().indexes.get(position)
    }

    fn relation_target(&self, relation: &crate::PlanRelationName) -> Option<(String, String)> {
        relation_target(self.snapshot, relation)
    }

    fn omit_large(&self, schema: &str, table: &str, include: &mut Vec<String>) -> Option<culprit_model::i18n::Message> {
        large_includes_in(self.snapshot, self.access.id(), schema, table, include)
            .map(|note| note.message(schema, table))
    }

    fn create_sql(&self, schema: &str, table: &str, keys: &[String], include: &[String]) -> Option<String> {
        let profile = self.access.profile();
        let target = IndexCatalogRows::from_snapshot(self.snapshot).target(schema, table);
        let online =
            if supports_online_index_in(self.snapshot, profile) { crate::Online::Yes } else { crate::Online::No };
        target.create_index(profile, online, keys, include, None)
    }

    fn restore(&self, index: &PortableIndex, include: &[String]) -> Fix {
        let restored = self
            .base
            .fields()
            .indexes
            .iter()
            .position(|row| std::ptr::eq(row, index))
            .and_then(|position| self.snapshot.indexes.get(position));
        restored.map_or_else(
            || Fix { summary: t!("view.plan_advice.index.definitions_unavailable"), sql: None, cost: None },
            |index| widen_fix_in(self.snapshot, self.access, index, include),
        )
    }

    fn write_cost(&self, schema: &str, table: &str) -> Option<IndexWriteCost> {
        index_write_cost(self.snapshot, self.access, schema, table)
    }

    fn engine_cost(&self) -> Option<culprit_model::i18n::Message> {
        self.access
            .profile()
            .requires_docdb_sharding_for_index_catalog()
            .then(|| crate::message!("common.new_index.ysql_cost"))
    }
}
