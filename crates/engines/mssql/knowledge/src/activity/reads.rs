//! Identity, observation authority and SQL for native activity reads.
pub mod action;
pub mod held;
pub mod waits;
use crate::row::{NativeRow, integer, invalid_data, text};
use culprit_model::error::SourceRefusal;
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_model::{DatabaseIdentity, Error, ErrorCode, Result};
use culprit_protocol::CollectionStop;

/// Session identifiers cross SQL Server's signed smallint boundary. Only the
/// server's canonical decimal spelling is suitable for a native lookup.
pub fn session_id(session: &str, invalid: fn() -> Error) -> Result<u64> {
    let id = culprit_model::session_number(session)?;
    if !(1..=i16::MAX as u64).contains(&id) || id.to_string() != session {
        return Err(invalid());
    }
    Ok(id)
}

pub const CURRENT_DATABASE_SCOPE: i64 = 1;
pub mod census_scope;
pub mod fields;
mod idle_connections;
pub mod page_server_reads;
pub mod query_memory;
pub mod roster;
pub mod session_context;
pub mod sql;
mod text_list;
mod transactions;
pub mod visibility;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IdentityDetail {
    Endpoint,
    AzureDatabase,
}
impl IdentityDetail {
    /// Projection selection for an already-validated native edition; it grants no platform or role admission.
    pub fn for_native_edition(edition: i64) -> Self {
        if edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE { Self::AzureDatabase } else { Self::Endpoint }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct ActivityContext {
    pub edition: i64,
    pub major: u32,
    pub database: DatabaseIdentity,
    pub epoch: Option<String>,
    pub at: String,
    pub writable: Option<bool>,
    pub replica_id: Option<String>,
    /// The service tier that Azure SQL Database reports. The other products don't have one.
    pub database_edition: Option<String>,
    pub request_page_server_read_capability: page_server_reads::Availability,
}
impl ActivityContext {
    pub fn version(&self) -> Result<crate::SqlServerVersion> {
        crate::SqlServerVersion::from_native(self.edition, self.major)
    }

    pub fn decode(row: &NativeRow, host: &str, port: u16, identity: IdentityDetail) -> Result<Self> {
        let (context, database_wide) = Self::observed(row, host, port, identity)?;
        if !database_wide {
            return Err(Self::visibility_error(row, &context)?);
        }
        Ok(context)
    }
    pub fn visibility_error(row: &NativeRow, context: &Self) -> Result<Error> {
        let grant = crate::probe::monitoring_grant(
            context.edition,
            context.major,
            &text(row, "reader_login")?,
            &text(row, "reader_user")?,
        );
        Ok(Self::hides_other_logins(&grant))
    }
    /// The login sees only its own requests until somebody gives it this right.
    pub fn hides_other_logins(grant: &str) -> Error {
        Error::new(ErrorCode::PermissionDenied, culprit_model::t!("provider.mssql.activity.visibility", grant = grant))
            .with_refusal(SourceRefusal::missing_right(crate::rights::STATE.named))
            .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::SourceUnavailable))
    }
    pub fn observed(row: &NativeRow, host: &str, port: u16, identity: IdentityDetail) -> Result<(Self, bool)> {
        let version = crate::SqlServerVersion::from_native(integer(row, "edition")?, crate::row::code(row, "major")?)?;
        let edition = version.engine_edition();
        if identity == IdentityDetail::AzureDatabase && !edition.is_azure_database() {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.azure_sql_only")));
        }
        let database_wide = crate::row::boolean(row, "database_wide")?;
        let mut database = DatabaseIdentity::server(crate::ID, &text(row, "database_name")?, host, port, None);
        let replica_id = crate::replica::id(row, "replica_id")?;
        let mut database_edition = None;
        let epoch = if identity == IdentityDetail::AzureDatabase {
            database_edition = crate::row::optional_text(row, "database_edition")?;
            database.incarnation = Some(text(row, "incarnation")?);
            Some(digest(
                &serde_json::to_vec(&(
                    "mssql-activity-v7",
                    text(row, "physical_incarnation")?,
                    text(row, "server_version")?,
                    integer(row, "compatibility_level")?,
                    &replica_id,
                ))
                .map_err(|_| invalid_data())?,
            ))
        } else {
            None
        };
        Ok((
            Self {
                edition: edition.code(),
                major: version.major.get(),
                database,
                epoch,
                at: canonical_time(&text(row, "observed_at")?)?,
                writable: crate::row::database_writable(row)?,
                replica_id,
                database_edition,
                request_page_server_read_capability: page_server_reads::capability(row)?,
            },
            database_wide,
        ))
    }
    pub fn same_source(&self, other: &Self) -> bool {
        self.edition == other.edition
            && self.major == other.major
            && self.database == other.database
            && self.epoch == other.epoch
            && self.writable == other.writable
            && self.replica_id == other.replica_id
            && self.database_edition == other.database_edition
            && self.request_page_server_read_capability == other.request_page_server_read_capability
    }
}
