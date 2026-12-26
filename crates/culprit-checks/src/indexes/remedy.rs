//! A statement plan and a native recommendation apply the same filter, access
//! layout, table existence and write-cost rules when considering a new index.
use super::AdmittedCatalog;
use super::filter_groups::ScanCatalog;
use super::filtered_scan;
use super::wording::NewIndexAdvice;
use culprit_check_kit::index_findings::write_cost::IndexWriteCost;
use culprit_check_kit::{
    IndexTarget,
    counter_period::CounterWindow,
    engine_policy::AnalysisPolicies,
    index_remedy::{self, IndexCatalog, IndexFix, IndexShape},
};
use culprit_model::{
    ResolvedServer, SnapshotBase,
    catalog::{ForeignKey, IndexStat},
    plan::PlanNode,
    workload::QueryStat,
};

/// Look up creation evidence only when the catalog cannot already serve the shape.
/// A missing table and a table with no write measurements are different cases.
pub fn choose<'t, P, C, V, W>(
    catalog: &impl ScanCatalog,
    server: ResolvedServer<'_>,
    policies: &AnalysisPolicies,
    shape: IndexShape<'_>,
    linked: &[&QueryStat<P, C, V, W>],
    target: impl FnOnce() -> Option<(IndexTarget<'t>, Option<IndexWriteCost>)>,
) -> IndexFix {
    let statements: Vec<_> = linked.iter().map(|q| (q.id.as_str(), q.text.as_str())).collect();
    let indexes = catalog.remedy_indexes(shape, server.engine().grammar(), &statements);
    index_remedy::choose_fix(
        &indexes,
        shape,
        linked.len(),
        |definition, include| policies.modify_existing_index(server.wire(), server.engine(), definition, include),
        |keys, include, summary| {
            let Some((table, writes)) = target() else {
                return NewIndexAdvice::missing_table(&format!("{}.{}", shape.schema, shape.table));
            };
            NewIndexAdvice::observe(server, policies, table, keys, include, writes).fix(summary)
        },
    )
}

impl<'a> IndexCatalog<'a> for AdmittedCatalog<'a> {
    fn base(&self) -> &'a SnapshotBase {
        self.base
    }

    fn reading(&self) -> CounterWindow {
        self.reading
    }

    fn all_read_members(&self) -> bool {
        self.usage().counts_every_reader()
    }

    fn covered_drop(&self, position: usize) -> Option<bool> {
        let catalog = &self.review;
        catalog.rows.get(position)?;
        Some(
            catalog.unused().contains(&position)
                || catalog.covered().iter().any(|&(redundant, _)| redundant == position),
        )
    }

    fn scan_rows(&self, node: &PlanNode, schema: &str, table: &str) -> Option<f64> {
        filtered_scan::scan_rows_in(self, node, schema, table)
    }

    fn leading_index(&self, schema: &str, table: &str, equality: &[String], keys: &[String]) -> Option<&'a IndexStat> {
        let position = filtered_scan::leading_index(self, schema, table, equality, keys)?;
        self.base.fields().indexes.get(position)
    }

    fn serves_foreign_key(&self, key: &ForeignKey) -> bool {
        self.search_indexes().any(|index| index.serves_foreign_key(key))
    }

    fn serving(&self, shape: IndexShape<'_>) -> Option<(&'a IndexStat, Vec<String>)> {
        let indexes = self.remedy_indexes(shape, self.server.engine().grammar(), &[]);
        let (position, keys) = index_remedy::serving_index(&indexes, shape)?;
        Some((self.base.fields().indexes.get(position)?, keys))
    }

    fn remedy(&self, shape: IndexShape<'_>, linked: &[&QueryStat], policies: &AnalysisPolicies) -> IndexFix {
        choose(self, self.server, policies, shape, linked, || {
            let tables = self.base.fields().tables.iter().map(|table| table.name.as_str());
            let gone = super::table_gone(shape.table, tables, || {
                !linked.is_empty() && linked.iter().all(|query| self.history(query))
            });
            (!gone).then(|| (self.target(shape.schema, shape.table), self.write_cost(shape.schema, shape.table)))
        })
    }

    fn remedy_costing(
        &self,
        shape: IndexShape<'_>,
        linked: &[&QueryStat],
        policies: &AnalysisPolicies,
        writes: Option<IndexWriteCost>,
    ) -> IndexFix {
        choose(self, self.server, policies, shape, linked, || Some((self.target(shape.schema, shape.table), writes)))
    }

    fn write_cost(&self, schema: &str, table: &str) -> Option<IndexWriteCost> {
        AdmittedCatalog::write_cost(self, schema, table)
    }
}
