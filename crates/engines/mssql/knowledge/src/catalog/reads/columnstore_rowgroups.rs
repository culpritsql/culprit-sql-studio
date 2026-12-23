//! Execute the exact selected catalog contracts in the provider's admitted read session.
pub mod capture;
use crate::columnstore_rowgroups::{
    ColumnstoreRowgroup, ColumnstoreSelection, ColumnstoreTargetProbe, MAX_ROWS, MssqlColumnstoreTarget, ROWGROUPS,
    TARGET,
};
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::CollectionStop;

#[cfg(feature = "native-reads")]
pub(crate) fn templates() -> Vec<String> {
    vec![TARGET.to_owned(), ROWGROUPS.to_owned()]
}

pub async fn target(
    reader: &mut impl SqlServerSession,
    target: &MssqlColumnstoreTarget,
) -> Result<ColumnstoreTargetProbe> {
    if !target.is_valid() {
        return Err(invalid_data());
    }
    let rows = reader
        .query(
            TARGET,
            vec![
                SqlParameter::Integer(i64::from(target.table.object_id)),
                SqlParameter::Integer(i64::from(target.index_id)),
                SqlParameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
            ],
            2,
        )
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(CollectionStop::SourceUnavailable.error()) };
    ColumnstoreTargetProbe::decode(row, target)
}
pub async fn read(
    reader: &mut impl SqlServerSession,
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
                SqlParameter::Integer(i64::from(limit) + 1),
                SqlParameter::Integer(i64::from(target.table.object_id)),
                SqlParameter::Integer(i64::from(target.index_id)),
                SqlParameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
            ],
            limit as usize + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    rows.iter().map(|row| ColumnstoreRowgroup::decode(row, target, index_type)).collect()
}
