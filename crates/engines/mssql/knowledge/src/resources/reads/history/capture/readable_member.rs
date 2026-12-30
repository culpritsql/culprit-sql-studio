//! Readonly resource history uses the same native window query/decoder and pager. The native current
//! role/reader is separate from the historical executor/member and never becomes sample.replica_id.
//! https://learn.microsoft.com/azure/azure-sql/database/read-scale-out#monitor-and-troubleshoot-read-only-replicas
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-resource-stats-azure-sql-database
use super::*;
use crate::database_identity::GovernanceProjection;
use crate::local_source;
use crate::resources::readable_history::MssqlReadableResourceHistory;
use culprit_model::time::ObservationBounds;

pub(super) async fn identity(reader: &mut impl SqlServerSession, host: &str, port: u16) -> Result<AzureDatabase> {
    let (owner, _) = AzureDatabase::observe(reader, host, port, GovernanceProjection::Identity).await?;
    if let AzureDatabase::Copy(context) = &owner {
        context.readable_resource_history_reader()?;
    }
    Ok(owner)
}
fn connection(reader: &impl SqlServerSession) -> Result<u64> {
    reader
        .connection_generation()
        .filter(|generation| *generation > 0)
        .ok_or_else(|| CollectionStop::SourceUnavailable.error())
}
fn require_connection(reader: &impl SqlServerSession, context: &local_source::Context) -> Result<()> {
    if context.connection_generation() != Some(connection(reader)?) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
pub(super) async fn recheck(
    reader: &mut impl SqlServerSession,
    before: &local_source::Context,
    host: &str,
    port: u16,
) -> Result<local_source::Context> {
    require_connection(reader, before)?;
    let after = before.recheck(reader, host, port).await?;
    require_connection(reader, before)?;
    if !before.same_observed_source(&after) || ObservationBounds::new(&before.activity.at, &after.activity.at).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    after.readable_resource_history_reader()?;
    Ok(after)
}
pub(super) fn observation(context: &AzureDatabase, inventory: &Inventory) -> Result<ResourceHistoryInventory> {
    match context {
        AzureDatabase::Primary { .. } => Ok(ResourceHistoryInventory::Database(inventory.history.clone())),
        AzureDatabase::Copy(context) => {
            let history = MssqlReadableResourceHistory {
                history: inventory.history.clone(),
                current_reader: Box::new(context.readable_resource_history_reader()?),
                observed_role: inventory.replica_role.and_then(MssqlResourceReplicaRole::from_native_code),
            };
            if !history.is_valid() {
                return Err(invalid_data());
            }
            Ok(ResourceHistoryInventory::Readable(Box::new(history)))
        }
    }
}
pub(super) fn validate_inventory(context: &AzureDatabase, inventory: &Inventory) -> Result<()> {
    let valid = match context {
        AzureDatabase::Primary { .. } => inventory.replica_role.is_none_or(|role| role == 0),
        AzureDatabase::Copy(_) => inventory.replica_role.is_none_or(|role| {
            matches!(
                MssqlResourceReplicaRole::from_native_code(role),
                Some(
                    MssqlResourceReplicaRole::HighAvailabilitySecondary
                        | MssqlResourceReplicaRole::GeoReplicationForwarder
                        | MssqlResourceReplicaRole::NamedReplica
                )
            )
        }),
    };
    if !valid {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
pub(super) fn validate_page(
    context: &AzureDatabase,
    inventory: &Inventory,
    rows: &[ResourceHistorySample],
) -> Result<()> {
    if matches!(context, AzureDatabase::Copy(_))
        && rows.iter().any(|sample| match sample {
            ResourceHistorySample::Database(sample) => {
                sample.replica_role != inventory.replica_role.and_then(MssqlResourceReplicaRole::from_native_code)
            }
            ResourceHistorySample::Pool(_) => true,
        })
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
pub(super) async fn page(
    reader: &mut impl SqlServerSession,
    context: &local_source::Context,
    host: &str,
    port: u16,
    window: &Window,
    cursor: Option<&str>,
    limit: u32,
) -> ReadResult<Vec<ResourceHistorySample>> {
    recheck(reader, context, host, port).await?;
    // An actual native error/cancel/budget stop returns immediately: no replacement SET or post-error read.
    let samples = resources::windowed_on_reader(reader, window, cursor, limit, context).await?;
    require_connection(reader, context)?;
    let rows = samples
        .into_iter()
        .map(|sample| {
            if sample.replica_role.is_none_or(|role| role == MssqlResourceReplicaRole::Primary) {
                return Err(CollectionStop::SourceChanged.error());
            }
            Ok(ResourceHistorySample::Database(sample))
        })
        .collect::<Result<Vec<_>>>()?;
    recheck(reader, context, host, port).await?;
    Ok(rows)
}
