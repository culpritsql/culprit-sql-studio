//! Exact local state only. The native DMV is locally relevant, possibly stale and not a topology inventory.
use super::selection::Part;
use super::{authority, native, *};
use crate::local_source::Context;
use crate::replication::samples::MssqlAzureReplicaState;
use crate::row::boolean;
use culprit_model::{Error, ErrorCode};
use culprit_protocol::NativeReadContext;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const MAX_LOCAL_ROWS: usize = 1;
const LOOKAHEAD_ROWS: usize = MAX_LOCAL_ROWS + 1;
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
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    let at = authority::batch_frame(row, owner, layout, None)?;
    let mut facts = Vec::new();
    if boolean(row, "state_present")? {
        let point = MssqlAzureReplicaState {
            database_id: crate::row::narrow(integer(row, "database_id")?)?,
            replica_id: crate::replica::id(row, "replica_id")?.ok_or_else(invalid_data)?,
            is_local: boolean(row, "is_local")?,
            database_writable: layout.database_writable,
            observed_at: at.clone(),
            group_id: optional_text(row, "group_id")?,
            group_database_id: optional_text(row, "group_database_id")?,
            progress: fields::database_progress(row)?,
        };
        let context = owner.completed(owner)?;
        // Frame time follows the original start; upper bound is confirmed by the source's existing after read.
        let context = NativeReadContext { observed_until: at.clone(), ..context };
        if !point.fits_read(&layout.scope, &context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        facts.push(OwnedSample::AzureLocal(Box::new(point)));
    } else if row.columns().any(|(name, value)| {
        !matches!(
            name,
            "selected_database_id" | "observer_replica_id" | "updateability" | "observed_at" | "state_present"
        ) && !matches!(value, crate::row::Val::Null)
    }) {
        return Err(invalid_data());
    }
    Ok((Part::Observed { selection: Selection::AzureLocalState, facts, complete: false, limited: false }, Some(at)))
}
pub fn sql(database_id: u32) -> String {
    crate::replication::azure_state_sql(database_id, &authority::local_projection(), LOOKAHEAD_ROWS)
}

#[cfg(test)]
mod tests;
