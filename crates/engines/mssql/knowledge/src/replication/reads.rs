//! One bounded native reader serves interactive replication advice and telemetry export.
pub mod capture;
use crate::replication::samples::{AvailabilityReplicaSample, GeoReplicationSample, OwnedSample, ReplicationPoint};
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::time::canonical_time;
use culprit_model::{Coverage, Result};
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;
pub mod authority;
pub mod azure_state;
mod fields;
pub mod hyperscale;
pub mod native;
pub mod selection;
pub use fields::{availability_replica, geo_link};
pub use selection::read_selected;

pub use crate::replication::{AvailabilityColumns, MAX_REPLICAS, availability_sql};
use crate::replication::{GEO, LAYOUT, availability_sql_for_scope};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    AvailabilityGroup,
    GeoLinks,
    Hyperscale,
    AzureLocalState,
}

pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    edition: i64,
    selection: Selection,
    limit: usize,
) -> Result<selection::Part> {
    read_for_scope(reader, edition, selection, limit, false).await.map(|(part, _)| part)
}
async fn read_for_scope<R: SqlServerSession>(
    reader: &mut R,
    edition: i64,
    selection: Selection,
    limit: usize,
    local_only: bool,
) -> Result<(selection::Part, Option<String>)> {
    let limit = limit.min(MAX_REPLICAS);
    let (sql, decode): (String, fn(&NativeRow) -> Result<OwnedSample>) = match selection {
        Selection::GeoLinks => (GEO.into(), geo_link),
        Selection::Hyperscale | Selection::AzureLocalState => return Err(invalid_data()), // Requires the independent held Context.
        Selection::AvailabilityGroup => {
            let layout = match native::read(reader, LAYOUT, 1).await? {
                native::NativeRows::Available(rows) => rows,
                native::NativeRows::Unavailable(error) => {
                    return Ok((selection::Part::Unavailable { selection, error }, None));
                }
            };
            let [layout] = layout.as_slice() else { return Err(invalid_data()) };
            // IsHadrEnabled is documented for boxed SQL Server, not Managed Instance. MI reads its
            // supported AG interface even when this property is NULL or zero.
            if crate::platform::BOXED_EDITIONS.contains(&edition) {
                match optional_integer(layout, "hadr_enabled")? {
                    Some(0) => return Ok((selection::Part::observed(selection, vec![]), None)),
                    Some(1) => {}
                    _ => return Err(CollectionStop::SourceUnavailable.error()),
                }
            }
            let columns = AvailabilityColumns {
                lag: layout_flag(layout, "lag_column")?,
                primary_role: layout_flag(layout, "primary_column")?,
                distributed: layout_flag(layout, "distributed_column")?,
                basic: layout_flag(layout, "basic_column")?,
                dtc: layout_flag(layout, "dtc_column")?,
                database_failover: layout_flag(layout, "database_failover_column")?,
                cluster: layout_flag(layout, "cluster_column")?,
                required_secondaries: layout_flag(layout, "required_secondaries_column")?,
                sequence: layout_flag(layout, "sequence_column")?,
                seeding: layout_flag(layout, "seeding_column")?,
                read_write_routing: layout_flag(layout, "read_write_routing_column")?,
            };
            (
                if local_only { availability_sql_for_scope(columns, true) } else { availability_sql(columns) },
                availability_replica,
            )
        }
    };
    let rows = match native::read(reader, &sql, limit + 1).await? {
        native::NativeRows::Available(rows) => rows,
        native::NativeRows::Unavailable(error) => return Ok((selection::Part::Unavailable { selection, error }, None)),
    };
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let at = if local_only {
        rows.first().map(|row| canonical_time(&text(row, "recovery_observed_at")?)).transpose()?
    } else {
        None
    };
    let mut keys = BTreeSet::new();
    let facts = rows
        .iter()
        .map(|row| {
            let fact = decode(row)?;
            if !fact.as_sample().is_valid() || !keys.insert(fact.as_sample().key()) {
                return Err(invalid_data());
            }
            Ok(fact)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((selection::Part::observed(selection, facts), at))
}

fn layout_flag(row: &NativeRow, name: &str) -> Result<bool> {
    match integer(row, name)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid_data()),
    }
}

fn native_code(row: &NativeRow, name: &str) -> Result<Option<u8>> {
    optional_integer(row, name)?.map(|value| value.try_into().map_err(|_| invalid_data())).transpose()
}

fn counter(row: &NativeRow, name: &str) -> Result<Option<String>> {
    Ok(optional_integer(row, name)?.map(|value| value.to_string()))
}
/// Same layout/projection/decoder; this selected route observes only the current local AG database row.
pub async fn local_secondary<R: SqlServerSession>(
    reader: &mut R,
    owner: &crate::local_source::Context,
) -> Result<(AvailabilityReplicaSample, String)> {
    if !crate::replication::permits_local_recovery(
        owner.activity.edition,
        owner.activity.major,
        owner.activity.writable,
    ) || !owner.is_qualified()
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let (part, at) = read_for_scope(reader, owner.activity.edition, Selection::AvailabilityGroup, 1, true).await?;
    let row = match part {
        selection::Part::Observed { mut facts, .. } if facts.len() == 1 => match facts.remove(0) {
            OwnedSample::Availability(row) => row,
            _ => return Err(invalid_data()),
        },
        selection::Part::Unavailable { error, .. } => return Err(error),
        _ => return Err(CollectionStop::SourceUnavailable.error()),
    };
    if row.database_id != Some(owner.database_id)
        || !crate::replication::confirms_local_secondary(
            owner.activity.writable,
            row.is_local,
            row.progress.is_primary,
            row.replica.as_ref().and_then(|replica| replica.role),
        )
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok((*row, at.ok_or_else(invalid_data)?))
}
