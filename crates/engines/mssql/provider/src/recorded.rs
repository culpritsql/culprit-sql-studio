//! Changes SQL Server dates itself: `sys.objects` keeps when each table, view, procedure, function and trigger was
//! created and last altered (a table's date also moves when one of its indexes is created or altered). Catalog only.

use crate::read::{NativeRead, Parameter, ReadError, invalid_data};
use culprit_model::{
    Result,
    period::{epoch, sql_timestamp},
};
use culprit_mssql_knowledge::catalog::changes::CatalogChange;

#[cfg(test)]
use culprit_mssql_knowledge::catalog::objects::MssqlCatalogObject;

/// Objects listed per scan, newest change first.
const MAX_OBJECTS: usize = 300;

pub(crate) use culprit_mssql_knowledge::catalog::sql::objects as select_sql;

pub(crate) async fn changes(client: &mut impl NativeRead, since: &str) -> Result<Vec<CatalogChange>> {
    // These UTC values retain the app's existing current-offset estimate; export keeps native local dates instead.
    let Some(since) = sql_timestamp(since) else { return Ok(Vec::new()) };
    let rows = client
        .query(
            &select_sql(true),
            vec![Parameter::Integer(MAX_OBJECTS as i64), Parameter::Text(since.clone())],
            MAX_OBJECTS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    let since = epoch(&format!("{}Z", since.replace(' ', "T"))).ok_or_else(invalid_data)?;
    let mut changes = Vec::new();
    for row in rows {
        changes.extend(CatalogChange::from_row(&row, since)?);
    }
    Ok(changes)
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
