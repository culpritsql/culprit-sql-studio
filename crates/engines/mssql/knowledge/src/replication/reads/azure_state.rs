//! Exact local state only. The native DMV is locally relevant, possibly stale and not a topology inventory.
use super::selection::Part;
use super::{authority, native, *};
use crate::local_source::Context;
use crate::replication::samples::MssqlAzureReplicaState;
use crate::row::{optional_code, optional_text, refused};
use culprit_model::{Error, ErrorCode};
use culprit_protocol::NativeReadContext;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const MAX_LOCAL_ROWS: usize = 1;
const LOOKAHEAD_ROWS: usize = MAX_LOCAL_ROWS + 1;
const FRAME_COLUMNS: &[&str] =
    &["selected_database_id", "observer_replica_id", "updateability", "observed_at", "state_present"];
pub async fn read(
    reader: &mut impl SqlServerSession,
    owner: &Context,
    layout: &authority::Layout,
    limit: usize,
) -> Result<(Part, Option<String>)> {
    if limit == 0 {
        return Ok((
            Part::Unavailable { selection: Selection::AzureLocalState, error: CollectionStop::RowLimit.error() },
            None,
        ));
    }
    if layout.local_state_columns != authority::LOCAL_STATE_COLUMNS {
        return Ok((
            Part::Unavailable {
                selection: Selection::AzureLocalState,
                error: Error::new(
                    ErrorCode::Unsupported,
                    culprit_model::t!("provider.mssql.replication.native_unavailable"),
                ),
            },
            None,
        ));
    }
    let rows = match native::read(reader, &sql(layout.scope.database_id), LOOKAHEAD_ROWS).await? {
        native::NativeRows::Available(rows) => rows,
        native::NativeRows::Unavailable(error) => {
            return Ok((Part::Unavailable { selection: Selection::AzureLocalState, error }, None));
        }
    };
    let at = authority::batch_frame(&rows, owner, layout)?;
    let row = only(&rows)?;
    let at = at.ok_or_else(invalid_data)?;
    if !boolean(row, "state_present")? {
        // The row that only says when nothing was found. That is no measured absence: the state of this replica exists,
        // but it can't be seen.
        fields::require_nothing(row, |name| !FRAME_COLUMNS.contains(&name))?;
        let error = Error::new(ErrorCode::NotFound, culprit_model::t!("provider.mssql.replication.native_unavailable"));
        return Ok((Part::Unavailable { selection: Selection::AzureLocalState, error }, None));
    }
    let mut unread = Vec::new();
    let points = crate::row::decode_rows([row], &mut unread, |row| {
        Ok(MssqlAzureReplicaState {
            database_id: optional_code(row, "database_id")?
                .ok_or_else(|| refused("database_id", ExpectedValue::WholeNumber, FoundValue::Null))?,
            replica_id: crate::row::id(row, "replica_id")?,
            is_local: boolean(row, "is_local")?,
            database_writable: layout.database_writable,
            observed_at: at.clone(),
            group_id: optional_text(row, "group_id")?,
            group_database_id: optional_text(row, "group_database_id")?,
            progress: fields::database_progress(row)?,
        })
    })?;
    // Frame time follows the original start; upper bound is confirmed by the source's existing after read.
    let context = NativeReadContext { observed_until: at.clone(), ..owner.completed(owner)? };
    if points.iter().any(|point| !point.belongs_to(&layout.scope, &context)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let facts = points.into_iter().map(|point| OwnedSample::AzureLocal(Box::new(point))).collect::<Vec<_>>();
    admit(&facts)?;
    Ok((Part::observed(Selection::AzureLocalState, facts, unread), Some(at)))
}
pub fn sql(database_id: u32) -> String {
    crate::replication::azure_state_sql(database_id, &authority::local_projection(), LOOKAHEAD_ROWS)
}

#[cfg(test)]
mod tests;
