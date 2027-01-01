//! Explicit selected Hyperscale topology through the replication reader. No ordinary-scan acquisition.
use super::selection::Part;
use super::{authority, native, *};
use crate::local_source::Context;
use crate::replication::hyperscale::MssqlHyperscaleReplica;
use crate::row::{optional_boolean, optional_code, optional_text};
use culprit_model::{Error, ErrorCode, coverage::WhyPartial};

pub const MAX_TOPOLOGY_ROWS: usize = 64;
const NATIVE_COLUMNS: i64 = 8;
const TOPOLOGY_COLUMNS: &[&str] = &[
    "replica_id",
    "replica_server_name",
    "replica_database_name",
    "is_local",
    "replica_role",
    "native_role",
    "local_database_id",
    "parent_replica_id",
];
pub async fn read_with_authority(
    reader: &mut impl SqlServerSession,
    owner: &Context,
    layout: &super::authority::Layout,
    limit: usize,
) -> Result<(Part, Option<String>)> {
    if limit == 0 {
        return Ok(unavailable(CollectionStop::RowLimit.error()));
    }
    if layout.database_edition != "Hyperscale" {
        return Ok((Part::NotApplicable { selection: Selection::Hyperscale }, None));
    }
    if layout.hyperscale_columns != NATIVE_COLUMNS {
        return Ok(unavailable(Error::new(
            ErrorCode::Unsupported,
            culprit_model::t!("provider.mssql.replication.native_unavailable"),
        )));
    }
    let scope = &layout.scope;
    let limit = limit.min(MAX_TOPOLOGY_ROWS);
    let rows = match native::read(reader, &sql(limit + 1, scope.database_id), limit + 1).await? {
        native::NativeRows::Available(rows) => rows,
        native::NativeRows::Unavailable(error) => return Ok(unavailable(error)),
    };
    let at = authority::batch_frame(&rows, owner, layout)?;
    let absent = rows.iter().map(|row| Ok(!boolean(row, "topology_present")?)).collect::<Result<Vec<_>>>()?;
    if rows.is_empty() || absent.contains(&true) {
        // The row that only says when nothing was found stands alone, and it has no values.
        let row = only(&rows)?;
        fields::require_nothing(row, |name| TOPOLOGY_COLUMNS.contains(&name))?;
        return Ok((Part::observed(Selection::Hyperscale, vec![], vec![]), at));
    }
    let (at, writable) = at.zip(owner.activity.writable).ok_or_else(invalid_data)?;
    let mut unread = Vec::new();
    let mut facts = crate::row::decode_rows(&rows, &mut unread, |row| {
        Ok(OwnedSample::Hyperscale(Box::new(MssqlHyperscaleReplica {
            selected_database_id: scope.database_id,
            observer_replica_id: scope.replica_id.clone(),
            database_writable: writable,
            observed_at: at.clone(),
            replica_id: crate::row::id(row, "replica_id")?,
            replica_server_name: optional_text(row, "replica_server_name")?,
            replica_database_name: optional_text(row, "replica_database_name")?,
            is_local: optional_boolean(row, "is_local")?,
            replica_role: optional_code(row, "replica_role")?,
            native_role: optional_text(row, "native_role")?,
            local_database_id: optional_code(row, "local_database_id")?,
            parent_replica_id: crate::row::optional_id(row, "parent_replica_id")?,
        })))
    })?;
    admit(&facts)?;
    let limited = facts.len() > limit;
    facts.truncate(limit);
    Ok((
        Part::Observed {
            selection: Selection::Hyperscale,
            facts,
            unread,
            hidden: None,
            why_partial: Some(WhyPartial::OneReplica),
            limited,
        },
        Some(at),
    ))
}
fn unavailable(error: Error) -> (Part, Option<String>) {
    (Part::Unavailable { selection: Selection::Hyperscale, error }, None)
}
use crate::replication::hyperscale_sql as sql;
