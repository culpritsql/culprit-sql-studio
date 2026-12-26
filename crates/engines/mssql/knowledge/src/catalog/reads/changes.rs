//! Changes SQL Server dates itself: `sys.objects` keeps when each table, view, procedure, function and trigger was
//! created and last altered (a table's date also moves when one of its indexes is created or altered). Catalog only.

use crate::catalog::changes::CatalogChange;
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::catalog::CatalogChangeEvent;
use culprit_model::coverage::sources::TABLES;
use culprit_model::period::{epoch, sql_timestamp};
use culprit_model::{Bounded, Result};

/// Objects listed per scan, newest change first.
const MAX_OBJECTS: usize = 300;

use crate::catalog::sql::{ObjectSelection, objects as select_sql};

pub async fn changes(client: &mut impl SqlServerSession, since: &str) -> Result<Vec<CatalogChangeEvent>> {
    // These UTC values retain the app's existing current-offset estimate; export keeps native local dates instead.
    let asked = since;
    let Some(since) = sql_timestamp(since) else { return Ok(Vec::new()) };
    let rows = client
        .query(
            &select_sql(ObjectSelection::ChangedSince),
            vec![SqlParameter::Integer(MAX_OBJECTS as i64 + 1), SqlParameter::Text(since.clone())],
            MAX_OBJECTS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    let since = epoch(&format!("{}Z", since.replace(' ', "T"))).ok_or_else(invalid_data)?;
    let (rows, more) = Bounded::of(rows, MAX_OBJECTS).into_parts();
    let mut changes = Vec::new();
    for row in &rows {
        changes.extend(CatalogChange::from_row(row, since)?.map(CatalogChange::into_event));
    }
    if more {
        // The list is in order of the last date of each object. Objects that changed before the last one are missing.
        let oldest = changes.last().map_or(asked, |change: &CatalogChangeEvent| &change.at).to_owned();
        changes.push(CatalogChangeEvent::older_unread(TABLES, "objects", &oldest, MAX_OBJECTS));
    }
    Ok(changes)
}
