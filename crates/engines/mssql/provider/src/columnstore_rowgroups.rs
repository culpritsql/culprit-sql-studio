//! Execute the exact selected catalog contracts in the provider's admitted read session.

use crate::read::{NativeRead, Parameter, ReadError, invalid_data};
use culprit_model::Result;
use culprit_mssql_knowledge::columnstore_rowgroups::ColumnstoreSelection;
use culprit_mssql_knowledge::columnstore_rowgroups::{
    ColumnstoreRowgroup, ColumnstoreTargetProbe, MAX_ROWS, MssqlColumnstoreTarget, ROWGROUPS, TARGET,
};
use culprit_protocol::CollectionStop;

pub(crate) async fn target(
    reader: &mut impl NativeRead,
    target: &MssqlColumnstoreTarget,
) -> Result<ColumnstoreTargetProbe> {
    if !target.is_valid() {
        return Err(invalid_data());
    }
    let rows = reader
        .query(
            TARGET,
            vec![
                Parameter::Integer(i64::from(target.table.object_id)),
                Parameter::Integer(i64::from(target.index_id)),
                Parameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
            ],
            2,
        )
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(CollectionStop::SourceUnavailable.error()) };
    ColumnstoreTargetProbe::decode(row, target)
}
pub(crate) async fn read(
    reader: &mut impl NativeRead,
    target: &MssqlColumnstoreTarget,
    index_type: u8,
    limit: u32,
) -> Result<Vec<ColumnstoreRowgroup>> {
    if limit == 0 || limit > MAX_ROWS || !target.is_valid() {
        return Err(invalid_data());
    }
    let rows = reader
        .query(
            ROWGROUPS,
            vec![
                Parameter::Integer(i64::from(limit) + 1),
                Parameter::Integer(i64::from(target.table.object_id)),
                Parameter::Integer(i64::from(target.index_id)),
                Parameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
            ],
            limit as usize + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    rows.iter().map(|row| ColumnstoreRowgroup::decode(row, target, index_type)).collect()
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub mod fixture;
#[cfg(test)]
pub(crate) mod tests;
