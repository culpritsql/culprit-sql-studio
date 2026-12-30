//! Native elastic-pool identity and retained history. The member database is a route and a consistency anchor;
//! it is never substituted for the pool. No undocumented incarnation or sampling period is invented.
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};

use super::*;
use crate::resources::pool::history::{PoolPricing, PoolResourceSample};
use crate::resources::pool::{pool_identity_query, pool_settings_membership_query};
use crate::session::{missing_reason, one};
use culprit_protocol::{SourcePartition, activity::MissingReason};

pub mod current;
pub mod native;
mod served;
pub use current::CurrentContext;
pub use served::ServedPool;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod settings;
pub use settings::{Context as SettingsContext, read as read_settings};

#[derive(Clone)]
pub struct Context {
    pub identity: SharedResourceIdentity,
    member: NativeIdentity,
    pricing: PoolPricing,
}
// Membership equality excludes the separately checked observation clock.
impl PartialEq for Context {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity && self.member == other.member && self.pricing == other.pricing
    }
}
impl Eq for Context {}

/// Even an unpooled member needs an exact physical route anchor. It is not substituted for pool identity.
#[derive(Clone, PartialEq, Eq)]
pub struct Membership {
    pub pool: Option<Context>,
    pub route: NativeIdentity,
    /// Whether the primary answered. Each readable copy of a pool has resources of its own.
    pub writable: bool,
}

pub async fn identity<R: SqlServerSession>(io: &mut R) -> Result<(Membership, String)> {
    decode_membership(&one(io, &pool_identity_query()).await?)
}

fn decode_membership(row: &NativeRow) -> Result<(Membership, String)> {
    let writable = crate::row::database_writable(row)?.ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    let observed_at = canonical_time(&text(row, "observed_at")?)?;
    let route = NativeIdentity::new(text(row, "server_name")?)
        .qualified("logical_database_guid", text(row, "incarnation")?)
        .qualified("physical_database_guid", text(row, "physical_incarnation")?);
    if !route.is_valid() {
        return Err(invalid_data());
    }
    let pool_name = match row.columns().find(|(key, _)| *key == "pool_name").map(|(_, value)| value) {
        Some(crate::row::Val::Null) => {
            return Ok((Membership { pool: None, route, writable }, observed_at));
        }
        Some(crate::row::Val::Text(name)) if !name.trim().is_empty() => name,
        _ => return Err(invalid_data()),
    };
    let context = Context {
        identity: SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new(text(row, "server_name")?).qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new(pool_name),
        },
        member: route.clone(),
        pricing: PoolPricing::from_membership(row)?,
    };
    if !context.identity.is_valid() {
        return Err(invalid_data());
    }
    Ok((Membership { pool: Some(context), route, writable }, observed_at))
}

/// The process that answers for this database, as the reads of its elastic pool name it. It lets an incident about what
/// they share open once. `None` if the database is in no pool, or if the server doesn't say so: then nobody may take
/// the two for the same.
pub(crate) async fn process_shared_by<R: SqlServerSession>(
    io: &mut R,
    server: &crate::local_source::Context,
) -> Result<Option<SourcePartition>> {
    if server.server_started_at().is_none() {
        return Ok(None);
    }
    let connection = io.connection_generation();
    let answer = one(io, &pool_settings_membership_query()).await;
    let membership = match answer.and_then(|row| decode_membership(&row)) {
        Ok((membership, _)) => membership,
        // What the server doesn't say in time costs only this answer, as long as the session goes on.
        Err(error) => match missing_reason(error.clone())? {
            MissingReason::NotInTime if !io.still_holds(connection) => return Err(error),
            _ => return Ok(None),
        },
    };
    server.check_transport(io.connection_generation())?;
    membership.pool.map(|pool| server.partition_of_pool(&pool.identity)).transpose()
}

pub async fn inventory<R: SqlServerSession>(io: &mut R, window: &Window) -> Result<Inventory> {
    Inventory::shared(&super::inventory_row(io, window, &super::sql::POOL.inventory()).await?, window)
}

pub async fn windowed<R: SqlServerSession>(
    io: &mut R,
    context: &Context,
    window: &Window,
    after: Option<&str>,
    limit: u32,
) -> ReadResult<Vec<PoolResourceSample>> {
    super::windowed_rows(io, window, after, limit, &super::sql::POOL.windowed())
        .await?
        .iter()
        .map(|row| PoolResourceSample::decode(row, context.pricing))
        .collect::<Result<Vec<_>>>()
        .map_err(ReadError::from)
}

#[cfg(test)]
mod tests;
