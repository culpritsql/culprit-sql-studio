//! Fingerprint the streamed catalog projections, including optional index counters.
use crate::catalog::{
    capture::CatalogRead,
    reads::{foreign_keys, index_operations, indexes, partitions, statistics, tables, triggers},
    sql::{self, CatalogWindow},
};
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;

pub(super) fn templates(read: CatalogRead, budget: &CollectionBudget) -> Vec<String> {
    let limit = MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize);
    let sql = match read {
        CatalogRead::Tables => tables::select_sql(&tables::Layout::new(true)),
        CatalogRead::Indexes => {
            indexes::window_sql(&indexes::Layout { with_dmvs: true, expression_limit: limit }, CatalogWindow::Seek)
        }
        CatalogRead::IndexOperations => {
            let mut statements = vec![index_operations::Layout::inventory_sql()];
            for layout in index_operations::Layout::declared_layouts() {
                statements.push(index_operations::select_sql(&layout));
            }
            return statements;
        }
        CatalogRead::Columns => sql::column_window(limit, CatalogWindow::Seek),
        CatalogRead::CheckConstraints => sql::check_constraints(limit),
        CatalogRead::ForeignKeys => foreign_keys::select_sql(),
        CatalogRead::Statistics => statistics::window_sql(CatalogWindow::Seek),
        CatalogRead::Objects => sql::objects(false),
        CatalogRead::Triggers => triggers::select_sql(triggers::Selection::AllDml),
        CatalogRead::Partitions => partitions::select_sql(partitions::Selection::AllIndexes, limit),
    };
    vec![sql]
}
