//! One bounded catalog projection supplies app columns and versioned export definitions.
use super::capture::{CatalogRecipe, ObjectsOf, expression_limit};
use crate::catalog::capture::CatalogRow;
use crate::catalog::columns::NativeColumn;
use crate::catalog::sql::{CatalogWindow, column_window};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::{
    GrammarProfile, Result,
    catalog::{ColumnInfo, MAX_CATALOG_EXPRESSION_BYTES},
};
use culprit_protocol::CollectionBudget;

const APPLICATION_COLUMNS: usize = 10_000;
pub use crate::catalog::sql::columns as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<Vec<ColumnInfo>> {
    let rows = super::bounded_rows(reader, &select_sql(MAX_CATALOG_EXPRESSION_BYTES), APPLICATION_COLUMNS).await?;
    rows.iter()
        .map(|row| {
            NativeColumn::decode(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar())
                .and_then(NativeColumn::project)
        })
        .collect()
}

pub struct Columns;
impl CatalogRecipe for Columns {
    type Layout = usize;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(limit: &usize, window: CatalogWindow) -> String {
        column_window(*limit, window)
    }
    fn decode(row: &NativeRow, limit: &usize, grammar: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Column(Box::new(NativeColumn::decode(row, *limit, grammar)?.definition)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}

#[cfg(test)]
mod tests;
