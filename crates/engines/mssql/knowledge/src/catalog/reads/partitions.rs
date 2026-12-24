//! Bounded partition metadata, shared by the app and export. Raw converted values never enter serialized facts.
use crate::catalog::expression as catalog_expression;
use crate::catalog::partitions::Boundary;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::{Result, catalog::MAX_CATALOG_EXPRESSION_BYTES};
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

#[cfg(test)]
mod tests;
