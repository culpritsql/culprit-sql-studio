//! Select indexable scans using admitted plans and measured or estimated selectivity.
use super::AdmittedCatalog;
use super::catalog::SearchIndex;
use super::filtered_scan::disabled_leading_index;
use super::filtered_scan::{leading_index, measured_keeps_few_in, scan_rows_in};
use culprit_check_kit::Scan;
use culprit_check_kit::index_findings::plan_target_in;
use culprit_check_kit::index_remedy::{CatalogIndex, IndexShape};
use culprit_check_kit::predicate_columns::predicate_columns;
use culprit_model::plan::{
    INDEX_KEEPS_AT_MOST, NodeKind, PlanNode, PortablePlan, condition_count, fixed_filtered_guess,
};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{EngineRefusal, Result, Roster};
use culprit_model::{format, t};

pub struct PlanReading<'a, Q> {
    position: usize,
    query: &'a Q,
    input: culprit_plans::insights::PlanInput<'a>,
}

impl<'a, P, C, V, W> PlanReading<'a, QueryStat<P, C, V, W>> {
    /// The plan owner identifies its monitoring statements. The workload owner
    /// still defines the statement counters and their measurement window.
    pub fn application(
        position: usize,
        query: &'a QueryStat<P, C, V, W>,
        input: culprit_plans::insights::PlanInput<'a>,
    ) -> Option<Self> {
        (!input.policy().is_monitoring_text(&query.text)).then_some(Self { position, query, input })
    }

    /// A heavy statement needs only its own admitted plan. Grouping by table
    /// and keys must not borrow a node from a different statement.
    pub fn indexable_nodes(
        self,
        workload: Option<&Workload<P, C, V, W>>,
        profile: &culprit_model::Profile,
        catalog: &impl ScanCatalog,
        permits_table: impl Fn(&str, &str) -> bool,
    ) -> Vec<u32> {
        select(std::iter::once(self), workload, profile, catalog, permits_table)
            .groups
            .into_iter()
            .flat_map(|group| group.queries)
            .map(|scan| scan.node.id)
            .collect()
    }

    /// Whether this plan can be judged: every filter without an index is measured.
    pub fn scans_are_measured(
        self,
        workload: Option<&Workload<P, C, V, W>>,
        profile: &culprit_model::Profile,
        catalog: &impl ScanCatalog,
        permits_table: impl Fn(&str, &str) -> bool,
    ) -> bool {
        select(std::iter::once(self), workload, profile, catalog, permits_table).measured
    }
}

/// Reject the whole selection if any position falls outside this workload.
pub fn selected_queries<P, C, V, W>(
    queries: &[QueryStat<P, C, V, W>],
    positions: impl Iterator<Item = usize>,
) -> Option<Vec<&QueryStat<P, C, V, W>>> {
    positions.map(|position| queries.get(position)).collect()
}

/// Scan selection reads only the catalog facts needed to interpret a plan.
/// Each projected index retains its original catalog position.
pub trait ScanCatalog {
    fn database(&self) -> &str;
    fn table_rows(&self, schema: &str, table: &str) -> Option<f64>;
    fn indexes(&self) -> impl Iterator<Item = SearchIndex<'_>>;

    /// A named plan reference cannot choose between competing captured definitions.
    fn named_index(&self, schema: &str, table: &str, name: &str) -> Option<SearchIndex<'_>> {
        let (row, _) = culprit_check_kit::index_findings::unique_index(
            self.indexes().map(|row| (row, row.index)),
            schema,
            table,
            name,
        )?;
        Some(row)
    }

    /// Keep the original position on the scored definition for report references.
    fn remedy_indexes(
        &self,
        shape: IndexShape<'_>,
        grammar: &culprit_model::GrammarProfile,
        asking: &[(&str, &str)],
    ) -> Vec<CatalogIndex<'_>> {
        self.indexes()
            .enumerate()
            .filter(|(_, row)| shape.targets(&row.index.schema, &row.index.table))
            .map(|(position, row)| {
                CatalogIndex::from_observation(
                    position,
                    row.index,
                    row.layout.can_seek(shape.equality),
                    grammar,
                    asking,
                )
            })
            .collect()
    }
}

pub fn same_keys(left: &[String], right: &[String]) -> bool {
    culprit_check_kit::index_findings::same_key_set(left.iter().map(String::as_str), right)
}

/// A scan keeps the admitted plan and exact node that established its selectivity.
/// The position refers to the original workload before monitoring statements were filtered.
pub struct MatchedScan<'a> {
    pub position: usize,
    pub query_id: &'a str,
    pub plan: &'a PortablePlan,
    pub node: &'a PlanNode,
}

pub struct ScanGroup<'a> {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub predicate: String,
    pub rows: f64,
    pub queries: Vec<MatchedScan<'a>>,
}

impl ScanGroup<'_> {
    pub fn positions(&self) -> impl Iterator<Item = usize> {
        self.queries.iter().map(|scan| scan.position)
    }

    /// Show compilation-time cardinality separately from collected table rows.
    pub fn row_basis(&self, table_rows: Option<f64>) -> String {
        let rows = format::count(self.rows);
        match table_rows {
            Some(table_rows) => {
                t!("check.filtered_scan.row_basis", rows = rows, table_rows = format::count(table_rows))
            }
            None => t!("check.filtered_scan.row_basis_unknown", rows = rows),
        }
    }
}

/// What a set of plans says about filtering tables without an index.
pub struct FilteredScans<'a> {
    pub groups: Vec<ScanGroup<'a>>,
    /// False when one of those filters might matter and nothing says how many rows it reads or keeps.
    pub measured: bool,
}

/// A selective scan competes with the full-scan and unused-index diagnoses.
/// All three consume the same statement positions, node references and catalog.
pub struct PreparedScans<'a> {
    catalog: AdmittedCatalog<'a>,
    groups: Vec<ScanGroup<'a>>,
    full_scan_queries: Vec<&'a QueryStat>,
}

impl<'a> PreparedScans<'a> {
    pub fn admit(
        catalog: AdmittedCatalog<'a>,
        scan: &Scan<'a>,
        roster: &Roster,
        permits_table: impl Fn(&str, &str) -> bool,
    ) -> Result<Self> {
        let profile = catalog.require_scan(scan)?;
        if !std::ptr::eq(roster.require(profile.id)?.spec(), profile) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let support = profile.check_support();
        let workload = catalog.base().fields().workload.as_ref();
        if workload.is_none() || !(support.filtered_scan || support.scan_heavy) {
            return Ok(Self { catalog, groups: Vec::new(), full_scan_queries: Vec::new() });
        }
        let mut readings = Vec::new();
        let mut full_scan_queries = Vec::new();
        let plans = culprit_model::CheckPlans::new(roster);
        for (position, query) in scan.base().queries().iter().enumerate() {
            if let Some(plan) = &query.plan {
                let policy = roster.require(&plan.engine)?.plan_policy();
                let input = culprit_plans::insights::PlanInput::for_policy(plan, policy)?;
                let Some(reading) = PlanReading::application(position, query, input) else { continue };
                if support.filtered_scan {
                    readings.push(reading);
                }
            } else if !support.scan_heavy || scan.application_query_profile(position, plans).is_none() {
                continue;
            }
            if support.scan_heavy {
                full_scan_queries.push(query);
            }
        }
        let groups = select(readings.into_iter(), workload, profile, &catalog, permits_table).groups;
        Ok(Self { catalog, groups, full_scan_queries })
    }

    pub(super) fn full_scan_queries(&self) -> impl Iterator<Item = &'a QueryStat> + '_ {
        self.full_scan_queries.iter().copied()
    }

    pub fn catalog(&self) -> &AdmittedCatalog<'a> {
        &self.catalog
    }

    pub(super) fn groups(&self) -> &[ScanGroup<'a>] {
        &self.groups
    }

    pub(super) fn covers_table(&self, schema: &str, table: &str) -> bool {
        self.groups
            .iter()
            .any(|group| group.schema.eq_ignore_ascii_case(schema) && group.table.eq_ignore_ascii_case(table))
    }

    pub fn covered_or_rebuilt(&self) -> Result<Vec<usize>> {
        let rebuilt = self.groups.iter().filter_map(|group| disabled_leading_index(&self.catalog, group));
        self.catalog.covered_or_rebuilt(rebuilt)
    }
}

pub fn select<'a, P: 'a, C: 'a, V: 'a, W: 'a>(
    queries: impl Iterator<Item = PlanReading<'a, QueryStat<P, C, V, W>>>,
    workload: Option<&Workload<P, C, V, W>>,
    profile: &culprit_model::Profile,
    catalog: &impl ScanCatalog,
    permits_table: impl Fn(&str, &str) -> bool,
) -> FilteredScans<'a> {
    let mut selected = FilteredScans { groups: Vec::new(), measured: true };
    let Some(workload) = workload else { return selected };
    let reads_count_examined_rows = profile.statement_metrics().reads == culprit_model::ReadUnit::RowsExamined;
    for PlanReading { position, query, input } in queries {
        let Some(impact) = culprit_check_kit::workload_finding::query_impact(workload, &[query]) else { continue };
        if impact.share < 0.005 {
            continue;
        }
        // A pasted plan owns its catalog references. Measurements still belong to the workload.
        let policy = input.policy().plan_profile();
        let plan = input.wire();
        let nodes = plan.nodes();
        for &node in &nodes {
            if culprit_plans::insights::original_indexed_view_input(policy, node) {
                continue;
            }
            if !matches!(node.kind, NodeKind::Scan | NodeKind::Seek) {
                continue;
            }
            if node.kind == NodeKind::Seek && node.seek_predicate.is_none() {
                continue;
            }
            let filter_parent =
                nodes.iter().copied().find(|p| p.op == "Filter" && p.children.iter().any(|c| c.id == node.id));
            let predicate = node.predicate.as_ref().or_else(|| filter_parent.and_then(|p| p.predicate.as_ref()));
            let Some(predicate) = predicate else { continue };
            // A partition a run would prune isn't read; a columnstore is read by segments, never sought.
            if node.facts().partition_pruning.is_some()
                || node.facts().storage.as_ref().is_some_and(|s| s.eq_ignore_ascii_case("ColumnStore"))
            {
                continue;
            }
            let Some((schema, table)) = plan_target_in(catalog.database(), policy, node) else { continue };
            if !permits_table(&schema, &table) {
                continue;
            }
            let size = scan_rows_in(catalog, node, &schema, &table)
                .or_else(|| filter_parent.and(node.act_rows).map(|read| read / node.runs()));
            // An unknown size is at most the table's. Without that either, it rules nothing out.
            let rows = size.or_else(|| catalog.table_rows(&schema, &table)).unwrap_or(f64::INFINITY);
            // This estimate is judged under the snapshot's read units, just like the workload counters below.
            // For a plan owned by another engine those units can differ from the plan owner's.
            let planned = plan_keeps_few(node, filter_parent, predicate, rows, reads_count_examined_rows);
            // What the runs measured, where they can say, outweighs the plan either way.
            let keeps_few = if node.kind == NodeKind::Seek {
                planned
            } else {
                measured_keeps_few_in(profile, query, rows).or(planned)
            };
            if rows < 10_000.0 || keeps_few == Some(false) {
                continue;
            }
            let keys = if node.kind == NodeKind::Seek {
                let Some(seek_pred) = node.seek_predicate.as_deref() else { continue };
                let seek_cols = predicate_columns(seek_pred);
                let filter_cols = predicate_columns(predicate);
                let seek_all: Vec<&String> = seek_cols.equality.iter().chain(&seek_cols.range).collect();
                let filter_all: Vec<&String> = filter_cols.equality.iter().chain(&filter_cols.range).collect();
                if seek_all.is_empty()
                    || filter_all.is_empty()
                    || filter_all.iter().all(|fc| seek_all.iter().any(|sc| sc.eq_ignore_ascii_case(fc)))
                {
                    continue;
                }
                let combined = format!("{seek_pred} AND {predicate}");
                let cols = predicate_columns(&combined);
                let mut keys = cols.equality.clone();
                keys.extend(cols.range.into_iter().take(1));
                if keys.is_empty() || leading_index(catalog, &schema, &table, &keys, &keys).is_some() {
                    continue;
                }
                keys
            } else {
                let cols = predicate_columns(predicate);
                let mut keys = cols.equality.clone();
                keys.extend(cols.range.into_iter().take(1));
                if keys.is_empty() || leading_index(catalog, &schema, &table, &cols.equality, &keys).is_some() {
                    continue;
                }
                keys
            };
            if size.is_none() || keeps_few.is_none() {
                selected.measured = false;
                continue;
            }
            let matched = MatchedScan { position, query_id: &query.id, plan, node };
            match selected
                .groups
                .iter_mut()
                .find(|g| g.schema == schema && g.table == table && same_keys(&g.keys, &keys))
            {
                Some(g) => {
                    if !g.queries.iter().any(|scan| scan.query_id == matched.query_id) {
                        g.queries.push(matched);
                    }
                }
                None => selected.groups.push(ScanGroup {
                    schema,
                    table,
                    keys,
                    predicate: predicate.clone(),
                    rows,
                    queries: vec![matched],
                }),
            }
        }
    }
    selected
}

/// Whether so few rows pass the filter that an index on it would help: as the plan's run counted, else as the optimizer
/// estimated. `None` when neither says. An index search that doesn't give the rows it read before its filter is one
/// case. A default guess is the other: PostgreSQL's for a parameter compared by range, MySQL's fixed 10% for an equality
/// it has no statistics for.
fn plan_keeps_few(
    node: &PlanNode,
    filter: Option<&PlanNode>,
    predicate: &str,
    rows: f64,
    reads_count_examined_rows: bool,
) -> Option<bool> {
    if let Some(passed) = node.act_rows {
        let (read, kept) = match filter {
            Some(filter) if node.rows_read.is_none() => (Some(passed), filter.act_rows),
            _ => (node.rows_read_total(), Some(passed)),
        };
        // A step that read nothing has nothing to save.
        let read = read?;
        return Some(read > 0.0 && kept? <= read * INDEX_KEEPS_AT_MOST);
    }
    let facts = node.facts();
    let guessed = facts.selectivity_guess.is_some()
        || facts.estimated_rows_unavailable
        || (reads_count_examined_rows
            && facts
                .estimated_filtered_percent
                .is_none_or(|percent| fixed_filtered_guess(percent, condition_count(predicate))));
    if guessed {
        None
    } else if node.kind == NodeKind::Seek {
        node.kept_share().map(|kept| kept <= INDEX_KEEPS_AT_MOST)
    } else {
        Some(node.est_rows_total() <= rows * node.est_executions.max(1.0) * INDEX_KEEPS_AT_MOST)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILTER: &str = "status = 'open'";
    const TABLE_ROWS: f64 = 100_000.0;

    fn step(kind: NodeKind, est_rows: f64) -> PlanNode {
        PlanNode {
            id: 1,
            names: Default::default(),
            op: "Read".into(),
            kind,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: Some(FILTER.into()),
            est_rows,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Default::default(),
            facts: Default::default(),
            children: Vec::new(),
        }
    }

    fn keeps_few(node: &PlanNode, counts_examined_rows: bool) -> Option<bool> {
        plan_keeps_few(node, None, FILTER, TABLE_ROWS, counts_examined_rows)
    }

    #[test]
    fn a_guess_about_what_a_filter_keeps_proves_nothing() {
        let mut scan = step(NodeKind::Scan, 100.0);
        assert_eq!(keeps_few(&scan, false), Some(true));
        assert_eq!(keeps_few(&step(NodeKind::Scan, 50_000.0), false), Some(false));

        scan.facts_mut().selectivity_guess = Some("a default".into());
        assert_eq!(keeps_few(&scan, false), None);
        scan.act_rows = Some(50_000.0);
        scan.rows_read = Some(TABLE_ROWS);
        scan.facts_mut().selectivity_guess = None;
        assert_eq!(keeps_few(&scan, false), Some(false), "what the run counted outweighs the estimate");
    }

    #[test]
    fn mysql_says_how_much_a_filter_keeps_or_nothing_does() {
        let mut scan = step(NodeKind::Scan, 100.0);
        assert_eq!(keeps_few(&scan, true), None, "without its share, the estimate could be a fixed guess");
        for (percent, expected) in [(10.0, None), (0.5, Some(true))] {
            scan.facts_mut().estimated_filtered_percent = Some(percent);
            assert_eq!(keeps_few(&scan, true), expected, "{percent}");
        }
    }

    #[test]
    fn an_index_search_needs_the_rows_it_read_before_its_filter() {
        let mut search = step(NodeKind::Seek, 100.0);
        assert_eq!(keeps_few(&search, false), None);
        for (read, expected) in [(TABLE_ROWS, true), (200.0, false)] {
            search.rows_read = Some(read);
            assert_eq!(keeps_few(&search, false), Some(expected), "{read}");
        }
        search.act_rows = Some(0.0);
        search.rows_read = Some(0.0);
        assert_eq!(keeps_few(&search, false), Some(false), "a search that read nothing has nothing to save");
    }
}
