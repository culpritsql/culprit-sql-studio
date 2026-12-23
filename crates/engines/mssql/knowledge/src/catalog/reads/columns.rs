//! One bounded catalog projection supplies app columns and versioned export definitions.
use crate::catalog::columns::NativeColumn;
use crate::session::SqlServerSession;
use culprit_model::{
    Result,
    catalog::{ColumnInfo, MAX_CATALOG_EXPRESSION_BYTES},
};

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

#[cfg(test)]
mod tests;
