//! Select indexable scans using admitted plans and measured or estimated selectivity.
use culprit_model::plan::{
    INDEX_KEEPS_AT_MOST, NodeKind, PlanNode, PortablePlan, condition_count, fixed_filtered_guess,
};
use culprit_model::{format, t};

pub struct PlanReading<'a, Q> {
    pub position: usize,
    pub query: &'a Q,
    pub plan: &'a PortablePlan,
    pub share: f64,
}

pub use culprit_check_kit::predicate_columns::PredicateColumns;

pub trait Measurements<Q> {
    fn query_id<'a>(&self, query: &'a Q) -> &'a str;
    fn original_indexed_view_input(&self, node: &PlanNode) -> bool;
    fn scan_target(&self, node: &PlanNode) -> Option<(String, String)>;
    fn permits_table(&self, schema: &str, table: &str) -> bool;
    fn scan_rows(&self, node: &PlanNode, schema: &str, table: &str) -> Option<f64>;
    fn measured_keeps_few(&self, query: &Q, rows: f64) -> Option<bool>;
    fn predicate_columns(&self, predicate: &str) -> PredicateColumns;
    fn existing_leading_index(&self, schema: &str, table: &str, equality: &[String], keys: &[String]) -> bool;
}

pub fn same_keys(left: &[String], right: &[String]) -> bool {
    left.iter().all(|l| right.iter().any(|r| r.eq_ignore_ascii_case(l)))
        && right.iter().all(|r| left.iter().any(|l| l.eq_ignore_ascii_case(r)))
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

pub fn select<'a, Q: 'a>(
    queries: impl Iterator<Item = PlanReading<'a, Q>>,
    reads_count_examined_rows: bool,
    evidence: &impl Measurements<Q>,
) -> Vec<ScanGroup<'a>> {
    let mut groups: Vec<ScanGroup> = Vec::new();
    for PlanReading { position, query, plan, share } in queries {
        if share < 0.005 {
            continue;
        }
        let nodes = plan.nodes();
        for &node in &nodes {
            if evidence.original_indexed_view_input(node) {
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
            let Some((schema, table)) = evidence.scan_target(node) else { continue };
            if !evidence.permits_table(&schema, &table) {
                continue;
            }
            let rows = evidence
                .scan_rows(node, &schema, &table)
                .or_else(|| filter_parent.and(node.act_rows).map(|read| read / node.runs()))
                .unwrap_or(0.0);
            // An estimate is the optimizer's word only where it isn't a default guess: PostgreSQL's for a parameter
            // compared by range, MySQL's fixed 10% for an equality it has no statistics for.
            // This estimate is judged under the snapshot's read units, just like the workload counters below.
            // For a plan owned by another engine those units can differ from the plan owner's.
            let guessed = node.facts().selectivity_guess.is_some()
                || (reads_count_examined_rows
                    && node
                        .facts()
                        .estimated_filtered_percent
                        .is_some_and(|f| fixed_filtered_guess(f, condition_count(predicate))));
            let kept_share = if let (Some(read), Some(filter)) = (node.act_rows, filter_parent)
                && node.rows_read.is_none()
            {
                filter.act_rows.filter(|_| read > 0.0).map(|kept| (kept / read).min(1.0))
            } else {
                node.kept_share()
            };
            let estimate_keeps_few = if node.act_rows.is_some() {
                kept_share.is_some_and(|kept| kept <= INDEX_KEEPS_AT_MOST)
            } else if node.kind == NodeKind::Seek {
                !guessed && kept_share.is_some_and(|kept| kept <= INDEX_KEEPS_AT_MOST)
            } else {
                !guessed && node.est_rows_total() <= rows * node.est_executions.max(1.0) * INDEX_KEEPS_AT_MOST
            };
            // What the runs measured, where they can say, outweighs the estimate either way.
            let keeps_few = if node.kind == NodeKind::Seek {
                estimate_keeps_few
            } else {
                evidence.measured_keeps_few(query, rows).unwrap_or(estimate_keeps_few)
            };
            if rows < 10_000.0 || !keeps_few {
                continue;
            }
            let keys = if node.kind == NodeKind::Seek {
                let Some(seek_pred) = node.seek_predicate.as_deref() else { continue };
                let seek_cols = evidence.predicate_columns(seek_pred);
                let filter_cols = evidence.predicate_columns(predicate);
                let seek_all: Vec<&String> = seek_cols.equality.iter().chain(&seek_cols.range).collect();
                let filter_all: Vec<&String> = filter_cols.equality.iter().chain(&filter_cols.range).collect();
                if seek_all.is_empty()
                    || filter_all.is_empty()
                    || filter_all.iter().all(|fc| seek_all.iter().any(|sc| sc.eq_ignore_ascii_case(fc)))
                {
                    continue;
                }
                let combined = format!("{seek_pred} AND {predicate}");
                let cols = evidence.predicate_columns(&combined);
                let mut keys = cols.equality.clone();
                keys.extend(cols.range.into_iter().take(1));
                if keys.is_empty() || evidence.existing_leading_index(&schema, &table, &keys, &keys) {
                    continue;
                }
                keys
            } else {
                let cols = evidence.predicate_columns(predicate);
                let mut keys = cols.equality.clone();
                keys.extend(cols.range.into_iter().take(1));
                if keys.is_empty() || evidence.existing_leading_index(&schema, &table, &cols.equality, &keys) {
                    continue;
                }
                keys
            };
            let matched = MatchedScan { position, query_id: evidence.query_id(query), plan, node };
            match groups.iter_mut().find(|g| g.schema == schema && g.table == table && same_keys(&g.keys, &keys)) {
                Some(g) => {
                    if !g.queries.iter().any(|scan| scan.query_id == matched.query_id) {
                        g.queries.push(matched);
                    }
                }
                None => groups.push(ScanGroup {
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
    groups
}
