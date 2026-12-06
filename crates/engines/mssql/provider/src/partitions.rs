//! Bounded partition metadata, shared by the app and export. Raw converted values never enter serialized facts.
use crate::read::{NativeRead, Parameter, ReadError, invalid_data};
#[cfg(test)]
use crate::value::Rec;
use culprit_model::{Result, catalog::MAX_CATALOG_EXPRESSION_BYTES};
use culprit_mssql_knowledge::catalog::expression as catalog_expression;
use culprit_mssql_knowledge::catalog::partitions::Boundary;
use culprit_protocol::CollectionStop;
const MAX_APPLICATION_BOUNDARIES: usize = 20_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::PartitionSelection as Selection;

pub(crate) use culprit_mssql_knowledge::catalog::sql::partitions as select_sql;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, maximum_bytes: usize) -> Result<Boundary> {
    Boundary::decode(row, maximum_bytes, crate::conn::standalone_owner().grammar())
}

pub(crate) async fn application(reader: &mut impl NativeRead) -> Result<Vec<Boundary>> {
    let rows = reader
        .query(
            &select_sql(Selection::BaseStorage, MAX_CATALOG_EXPRESSION_BYTES),
            vec![Parameter::Integer((MAX_APPLICATION_BOUNDARIES + 1) as i64)],
            MAX_APPLICATION_BOUNDARIES + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_BOUNDARIES {
        return Err(CollectionStop::RowLimit.error());
    }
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

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
