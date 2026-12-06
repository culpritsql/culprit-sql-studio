//! Native foreign keys retain ordered column identities and flags before projection into app relationships.
use crate::read::{NativeRead, Parameter, ReadError};
use culprit_model::{Result, catalog::ForeignKey};
use culprit_mssql_knowledge::catalog::foreign_keys::MssqlForeignKey;
use culprit_protocol::CollectionStop;

const MAX_APPLICATION_KEYS: usize = 10_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::foreign_key_relation_issues as issues_sql;

pub(crate) use culprit_mssql_knowledge::catalog::sql::foreign_keys as select_sql;

pub(crate) async fn application<R: NativeRead>(reader: &mut R) -> Result<Vec<ForeignKey>> {
    let rows = reader
        .query(&select_sql(), vec![Parameter::Integer((MAX_APPLICATION_KEYS + 1) as i64)], MAX_APPLICATION_KEYS + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_KEYS {
        return Err(CollectionStop::RowLimit.error());
    }
    rows.iter().map(|row| MssqlForeignKey::decode(row).map(MssqlForeignKey::into_foreign_key)).collect()
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
