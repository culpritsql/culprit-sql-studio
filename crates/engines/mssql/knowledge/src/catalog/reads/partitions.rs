//! Bounded partition metadata, shared by the app and export. Raw converted values never enter serialized facts.
use super::capture::{CatalogRecipe, ObjectsOf, expression_limit};
use crate::catalog::capture::CatalogRow;
use crate::catalog::expression as catalog_expression;
use crate::catalog::partitions::Boundary;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError, invalid_data};
use crate::session::SqlServerSession;
use culprit_model::{GrammarProfile, Result, catalog::MAX_CATALOG_EXPRESSION_BYTES};
use culprit_protocol::CollectionBudget;
const MAX_APPLICATION_BOUNDARIES: usize = 20_000;
pub use crate::catalog::sql::PartitionSelection as Selection;

pub use crate::catalog::sql::partitions as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application(reader: &mut impl SqlServerSession) -> Result<Vec<Boundary>> {
    let rows = super::bounded_rows(
        reader,
        &select_sql(Selection::BaseStorage, MAX_CATALOG_EXPRESSION_BYTES),
        MAX_APPLICATION_BOUNDARIES,
    )
    .await?;
    let values = rows
        .iter()
        .map(|row| Boundary::decode(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar()))
        .collect::<Result<Vec<_>>>()?;
    for value in &values {
        if value.definition.index_id > 1 {
            return Err(invalid_data());
        }
        if let Some(expression) = &value.definition.display_value {
            catalog_expression::require_available(expression)?;
        }
    }
    Ok(values)
}

pub struct Partitions;
impl CatalogRecipe for Partitions {
    type Layout = usize;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(maximum_bytes: &usize, window: CatalogWindow) -> String {
        select_sql(Selection::AllIndexes(window), *maximum_bytes)
    }
    fn decode(row: &NativeRow, maximum_bytes: &usize, grammar: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Partition(Box::new(Boundary::decode(row, *maximum_bytes, grammar)?.definition)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}

#[cfg(test)]
mod tests;
