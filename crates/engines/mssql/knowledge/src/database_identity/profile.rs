//! Database profile and primary-only identity projections of one held session.
use super::{GovernanceProjection, GovernanceRead, read_azure_detail};
use crate::query_store::reads::catalog_sql as sql;
use crate::row::{integer, invalid_data as malformed};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{DatabaseIdentity, Error, ErrorCode, Result, error::SourceRefusal, t};
pub struct DatabaseProfile {
    pub edition: i64,
    pub configured_log_rates: Result<bool>,
}

/// Whoever names a pool says with that what kind of server it is. On another one the connection is wrong.
pub async fn ensure_supported<R: SqlServerSession>(session: &mut R) -> Result<()> {
    let profile = observed_profile(session, GovernanceProjection::Identity).await?;
    if profile.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        return Err(Error::new(ErrorCode::Unsupported, t!("collection.azure_sql_only")));
    }
    Ok(())
}

/// Whether the server is one of the `editions` that a read declares. A saved address says nothing about it, because a server
/// can have a name of the customer's own. So the server is asked before it gets any statement of the read.
pub async fn ensure_offered<R: SqlServerSession>(session: &mut R, editions: &[i64]) -> Result<()> {
    offered_profile(session, GovernanceProjection::Identity, editions, SourceRefusal::NOT_OFFERED).await.map(drop)
}

/// The same, with what the server said about itself, or with this refusal.
pub async fn offered_profile<R: SqlServerSession>(
    session: &mut R,
    detail: GovernanceProjection,
    editions: &[i64],
    refusal: SourceRefusal,
) -> Result<DatabaseProfile> {
    let profile = observed_profile(session, detail).await?;
    if editions.contains(&profile.edition) { Ok(profile) } else { Err(refusal.into_error()) }
}

mod probe;
pub use probe::is_empty_profile_probe;

/// Observe the held session profile. The selected source decides which editions it accepts.
pub async fn observed_profile<R: SqlServerSession>(
    session: &mut R,
    detail: GovernanceProjection,
) -> Result<DatabaseProfile> {
    let query = sql::edition(detail);
    let rows = session.query(&query, vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else {
        return Err(malformed());
    };
    let edition = integer(row, "edition")?;
    let configured_log_rates = match detail {
        GovernanceProjection::Identity => Ok(false),
        GovernanceProjection::ConfiguredLogRates => crate::resources::log_rates::capability(row),
    };
    Ok(DatabaseProfile { edition, configured_log_rates })
}

pub async fn identity<R: SqlServerSession>(
    session: &mut R,
    host: &str,
    port: u16,
) -> Result<(DatabaseIdentity, String)> {
    let context = identity_detail(session, host, port, GovernanceProjection::Identity).await?;
    Ok((context.database, context.physical_incarnation))
}

/// Query Store history is a logical-database authority replicated to readable members. Reading it does not
/// authorize replica-local operational sources or establish that this member captured the retained executions.
pub struct DatabaseContext {
    pub database: DatabaseIdentity,
    pub physical_incarnation: String,
    pub configured_log_rates: Result<Option<crate::resources::log_rates::ConfiguredLogRateLimits>>,
}

pub async fn identity_detail<R: SqlServerSession>(
    session: &mut R,
    host: &str,
    port: u16,
    detail: GovernanceProjection,
) -> Result<DatabaseContext> {
    let read = read_azure_detail(session, detail).await?;
    crate::row::require_primary(read.context.writable)?;
    resolved_database_context(read, host, port)
}

fn resolved_database_context(read: GovernanceRead, host: &str, port: u16) -> Result<DatabaseContext> {
    let (database, physical_incarnation) = read.context.history_identity(host, port)?;
    Ok(DatabaseContext { database, physical_incarnation, configured_log_rates: read.configured_log_rates })
}
