//! One bounded catalog projection supplies app columns and versioned export definitions.
use crate::read::{NativeRead, Parameter, ReadError};
#[cfg(test)]
use crate::value::Rec;
use culprit_model::{
    Result,
    catalog::{ColumnInfo, MAX_CATALOG_EXPRESSION_BYTES},
};
use culprit_mssql_knowledge::catalog::columns::NativeColumn;
use culprit_protocol::CollectionStop;

const APPLICATION_COLUMNS: usize = 10_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::columns as select_sql;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, limit: usize) -> Result<NativeColumn> {
    NativeColumn::decode(row, limit, crate::conn::standalone_owner().grammar())
}

pub(crate) async fn application<R: NativeRead>(reader: &mut R) -> Result<Vec<ColumnInfo>> {
    let rows = reader
        .query(
            &select_sql(MAX_CATALOG_EXPRESSION_BYTES),
            vec![Parameter::Integer((APPLICATION_COLUMNS + 1) as i64)],
            APPLICATION_COLUMNS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > APPLICATION_COLUMNS {
        return Err(CollectionStop::RowLimit.error());
    }
    rows.iter()
        .map(|row| {
            NativeColumn::decode(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar())
                .and_then(NativeColumn::project)
        })
        .collect()
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
