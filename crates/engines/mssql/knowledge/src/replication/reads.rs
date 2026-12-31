//! One bounded native reader serves interactive replication advice and telemetry export.
pub mod capture;
use crate::replication::samples::{AvailabilityReplicaSample, GeoReplicationSample, OwnedSample, ReplicationPoint};
use crate::row::{NativeRow, RowError, boolean, integer, invalid_data, only, optional_integer, text};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::error::{ExpectedValue, FoundValue, RefusedAnswer};
use culprit_model::{Coverage, Result, coverage::HiddenRows};
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;
pub mod authority;
pub mod azure_state;
mod fields;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod hyperscale;
pub mod native;
pub mod selection;
pub use capture::Replication;
pub use fields::{availability_replica, geo_link};
pub use selection::read_selected;

pub use crate::replication::{AvailabilityColumns, MAX_REPLICAS, availability_sql};
use crate::replication::{GEO, LAYOUT, local_availability_sql};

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
    read_for_scope(reader, edition, selection, limit, None).await.map(|(part, _)| part)
}

/// How a row of one kind of replication becomes a sample.
type Decode = fn(&NativeRow) -> Result<OwnedSample, RowError>;

async fn read_for_scope<R: SqlServerSession>(
    reader: &mut R,
    edition: i64,
    selection: Selection,
    limit: usize,
    local: Option<u32>,
) -> Result<(selection::Part, Option<String>)> {
    let limit = limit.min(MAX_REPLICAS);
    let (sql, decode, hidden): (String, Decode, Option<HiddenRows>) = match selection {
        Selection::GeoLinks => (GEO.into(), geo_link, None),
        Selection::Hyperscale | Selection::AzureLocalState => return Err(invalid_data()), // Requires the independent held Context.
        Selection::AvailabilityGroup => {
            let layout = match native::read(reader, LAYOUT, 1).await? {
                native::NativeRows::Available(rows) => rows,
                native::NativeRows::Unavailable(error) => {
                    return Ok((selection::Part::Unavailable { selection, error }, None));
                }
            };
            let layout = only(&layout)?;
            // IsHadrEnabled is documented for boxed SQL Server, not Managed Instance. MI reads its
            // supported AG interface even when this property is NULL or zero.
            if crate::platform::BOXED_EDITIONS.contains(&edition) {
                match optional_integer(layout, "hadr_enabled")? {
                    Some(0) => return Ok((selection::Part::observed(selection, vec![], vec![]), None)),
                    Some(1) => {}
                    _ => return Err(CollectionStop::SourceUnavailable.error()),
                }
            }
            let columns = AvailabilityColumns {
                lag: boolean(layout, "lag_column")?,
                primary_role: boolean(layout, "primary_column")?,
                distributed: boolean(layout, "distributed_column")?,
                basic: boolean(layout, "basic_column")?,
                dtc: boolean(layout, "dtc_column")?,
                database_failover: boolean(layout, "database_failover_column")?,
                cluster: boolean(layout, "cluster_column")?,
                required_secondaries: boolean(layout, "required_secondaries_column")?,
                sequence: boolean(layout, "sequence_column")?,
                seeding: boolean(layout, "seeding_column")?,
                read_write_routing: boolean(layout, "read_write_routing_column")?,
            };
            (
                if local.is_some() { local_availability_sql(columns) } else { availability_sql(columns) },
                availability_replica,
                hidden_names(layout)?,
            )
        }
    };
    let rows = match local {
        Some(database) => native::read_about(reader, &sql, database, limit + 1).await?,
        None => native::read(reader, &sql, limit + 1).await?,
    };
    let rows = match rows {
        native::NativeRows::Available(rows) => rows,
        native::NativeRows::Unavailable(error) => return Ok((selection::Part::Unavailable { selection, error }, None)),
    };
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let at = if local.is_some() {
        rows.first().map(|row| crate::row::time(row, "recovery_observed_at")).transpose()?
    } else {
        None
    };
    let mut unread = Vec::new();
    let facts = crate::row::decode_rows(&rows, &mut unread, decode)?;
    admit(&facts)?;
    let has_every_name = facts.iter().all(OwnedSample::names_observed);
    let part = selection::Part::observed(selection, facts, unread);
    Ok((part.without_names(hidden.filter(|_| !has_every_name)), at))
}

/// Why the two catalog views can leave out a group or a replica. They refuse nothing.
fn hidden_names(layout: &NativeRow) -> Result<Option<HiddenRows>> {
    let right = crate::rights::EVERY_OBJECT_OF_THE_SERVER;
    Ok(match crate::row::optional_boolean(layout, "names_visible")? {
        Some(true) => None,
        Some(false) => Some(HiddenRows::Lacks(right)),
        None => Some(HiddenRows::NotKnown(right)),
    })
}

/// Each value can stand in its column, and no two rows are about the same member.
fn admit(facts: &[OwnedSample]) -> Result<()> {
    let mut keys = BTreeSet::new();
    let answer = facts.iter().map(OwnedSample::as_sample).find_map(|sample| {
        let again = || RefusedAnswer::column(sample.key_column(), ExpectedValue::Id, FoundValue::OtherValue);
        sample.refused().or_else(|| (!keys.insert(sample.key())).then(again))
    });
    answer.map_or(Ok(()), |answer| Err(invalid_data().with_refused_answer(answer)))
}

/// Same layout/projection/decoder; this selected route observes only the local AG row of one database. `None` if the database is
/// in no group of this server. Then it takes no writes for another reason, for example because somebody set it to read-only.
pub async fn local_secondary<R: SqlServerSession>(
    reader: &mut R,
    owner: &crate::local_source::Context,
    database: u32,
) -> Result<Option<(AvailabilityReplicaSample, String, Option<HiddenRows>)>> {
    owner.require_run()?;
    // The caller knows from the database itself that it takes no writes.
    let writable = Some(false);
    if !crate::replication::permits_local_recovery(owner.activity.edition, owner.activity.major, writable) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let (part, at) =
        read_for_scope(reader, owner.activity.edition, Selection::AvailabilityGroup, 1, Some(database)).await?;
    let (row, hidden) = match part {
        selection::Part::Observed { facts, .. } if facts.is_empty() => return Ok(None),
        selection::Part::Observed { mut facts, hidden, .. } if facts.len() == 1 => match facts.remove(0) {
            OwnedSample::Availability(row) => (row, hidden),
            _ => return Err(invalid_data()),
        },
        selection::Part::Unavailable { error, .. } => return Err(error),
        _ => return Err(CollectionStop::SourceUnavailable.error()),
    };
    if row.database_id != Some(database)
        || !crate::replication::confirms_local_secondary(
            writable,
            row.is_local,
            row.progress.is_primary,
            row.replica.as_ref().and_then(|replica| replica.role),
        )
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Some((*row, at.ok_or_else(invalid_data)?, hidden)))
}

#[cfg(test)]
mod tests;
