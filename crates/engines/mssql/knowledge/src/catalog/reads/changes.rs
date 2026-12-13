//! Changes SQL Server dates itself: `sys.objects` keeps when each table, view, procedure, function and trigger was
//! created and last altered (a table's date also moves when one of its indexes is created or altered). Catalog only.

use crate::catalog::changes::CatalogChange;
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::period::{epoch, sql_timestamp};

/// Objects listed per scan, newest change first.
const MAX_OBJECTS: usize = 300;

use crate::catalog::sql::objects as select_sql;

pub async fn changes(client: &mut impl SqlServerSession, since: &str) -> Result<Vec<CatalogChange>> {
    // These UTC values retain the app's existing current-offset estimate; export keeps native local dates instead.
    let Some(since) = sql_timestamp(since) else { return Ok(Vec::new()) };
    let rows = client
        .query(
            &select_sql(true),
            vec![SqlParameter::Integer(MAX_OBJECTS as i64), SqlParameter::Text(since.clone())],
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
