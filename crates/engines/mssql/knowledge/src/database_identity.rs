//! SQL Server logical/physical database authority and fixed governance projections.
pub mod acquisition;
pub mod azure;
pub mod catalog;
pub mod profile;
use crate::activity::reads::{IdentityDetail, visibility::MISSING_RIGHT_ERRORS};
use crate::resources::log_rates;
use crate::row::{NativeRow, database_writable, integer, invalid_data, optional_text, text};
use crate::session::SqlServerSession;
use culprit_model::error::SourceRefusal;
use culprit_model::{DatabaseIdentity, Error, Result};
use culprit_protocol::CollectionStop;

/// Existing collector identity admission stays strict even though ordinary history can retain unknown identity.
#[derive(Debug)]
pub struct GovernanceRead {
    pub context: DatabaseAuthority,
    pub configured_log_rates: Result<Option<crate::resources::log_rates::ConfiguredLogRateLimits>>,
}

pub async fn read_azure(reader: &mut impl SqlServerSession) -> Result<DatabaseAuthority> {
    Ok(read_azure_detail(reader, GovernanceProjection::Identity).await?.context)
}

/// Azure identity reads join the current database to the caller's visible governance rows.
/// A missing match cannot establish why the database is invisible. Duplicates are malformed.
pub(crate) fn current_database_row(rows: &[NativeRow], identity: IdentityDetail) -> Result<&NativeRow> {
    match rows {
        [row] => Ok(row),
        [] if identity == IdentityDetail::AzureDatabase => {
            Err(culprit_model::Error::not_found(culprit_model::t!("provider.mssql.catalog.metadata_unavailable")))
        }
        _ => Err(invalid_data()),
    }
}

pub async fn read_azure_detail(
    reader: &mut impl SqlServerSession,
    detail: GovernanceProjection,
) -> Result<GovernanceRead> {
    let rows =
        reader.query(&azure_query_detail(detail), vec![], 2).await.map_err(|error| refused(error.into_error()))?;
    let row = current_database_row(&rows, IdentityDetail::AzureDatabase)?;
    let context = DatabaseAuthority::from_governance(row)?;
    let configured_log_rates = if detail == GovernanceProjection::ConfiguredLogRates {
        context.configured_log_rates(row, "configured_log_observed_at")
    } else {
        Ok(None)
    };
    Ok(GovernanceRead { context, configured_log_rates })
}

pub(crate) const AZURE_SQL_DATABASE_EDITION: i64 = crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GovernanceProjection {
    #[default]
    Identity,
    ConfiguredLogRates,
}

const AZURE_COLUMNS: &str = "database_name,CONVERT(varchar(36),logical_database_guid) AS incarnation,CONVERT(varchar(36),physical_database_guid) AS physical_incarnation,CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability";
/// Azure SQL Database says here which database this is. Its name alone could belong to another one tomorrow.
const AZURE_VIEW: &str = "sys.dm_user_db_resource_governance";
const AZURE_RELATION: &str = "sys.dm_user_db_resource_governance WHERE database_id=DB_ID() AND database_name=DB_NAME()";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseAuthority {
    pub database: String,
    /// `logical_database_guid` of Azure SQL Database, "a unique identifier for a user database that remains unchanged through
    /// the life of a user database". A restart, a failover and another service objective leave it as it is.
    /// <https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-user-db-resource-governor-azure-sql-database>
    /// No page says what a copy or a restored database gets, so the address of the server has to be the same as well. If a
    /// database restored under its old name on its old server gets the same one, it counts as the one before. Any other SQL
    /// Server has none, because its `database_id` is given out again.
    pub incarnation: Option<String>,
    physical_incarnation: Option<String>,
    pub writable: Option<bool>,
    pub edition: i64,
}

/// Every read of Azure SQL Database asks [`AZURE_VIEW`] in its first statement. If the login lacks a right for that
/// statement, it's this one.
pub fn refused(error: Error) -> Error {
    if !error.is_about_a_right() {
        return error;
    }
    let refused =
        SourceRefusal::missing_for_every_read(AZURE_VIEW, crate::rights::AZURE_SERVER_STATE.named).into_error();
    match error.diagnostic().and_then(|diagnostic| diagnostic.class) {
        Some(class) => refused.with_class(class),
        None => refused,
    }
}

impl DatabaseAuthority {
    fn decode(row: &NativeRow, edition: i64) -> Result<Self> {
        let value = Self {
            database: text(row, "database_name")?,
            incarnation: optional_text(row, "incarnation")?,
            physical_incarnation: optional_text(row, "physical_incarnation")?,
            writable: database_writable(row)?,
            edition,
        };
        if value.database.trim().is_empty()
            || value.incarnation.is_some() != value.physical_incarnation.is_some()
            || value.incarnation.as_deref().is_some_and(str::is_empty)
            || value.physical_incarnation.as_deref().is_some_and(str::is_empty)
            || edition != AZURE_SQL_DATABASE_EDITION && value.incarnation.is_some()
        {
            return Err(invalid_data());
        }
        Ok(value)
    }

    pub fn from_governance(row: &NativeRow) -> Result<Self> {
        let context = Self::decode(row, AZURE_SQL_DATABASE_EDITION)?;
        if context.incarnation.is_none() {
            return Err(invalid_data());
        }
        Ok(context)
    }

    pub fn from_window(row: &NativeRow) -> Result<Self> {
        let edition = integer(row, "engine_edition")?;
        let rows = integer(row, "native_identity_rows")?;
        if rows > 1 {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = Self::decode(row, edition)?;
        if rows == 0 && context.incarnation.is_some() || edition != AZURE_SQL_DATABASE_EDITION && rows != 0 {
            return Err(invalid_data());
        }
        Ok(context)
    }

    /// Identity of a retained observation includes both the logical database and its physical incarnation.
    pub fn history_identity(&self, host: &str, port: u16) -> Result<(DatabaseIdentity, String)> {
        let incarnation = self.physical_incarnation().ok_or_else(invalid_data)?;
        Ok((self.identity(host, port), incarnation.to_owned()))
    }

    pub fn identity(&self, host: &str, port: u16) -> DatabaseIdentity {
        let mut identity = DatabaseIdentity::server(crate::ID, &self.database, host, port, None);
        identity.incarnation = self.incarnation.clone();
        identity
    }

    pub fn configured_log_rates(
        &self,
        row: &NativeRow,
        clock: &str,
    ) -> Result<Option<log_rates::ConfiguredLogRateLimits>> {
        self.incarnation
            .as_ref()
            .map(|incarnation| log_rates::ConfiguredLogRateLimits::decode(row, incarnation, clock))
            .transpose()
    }

    pub fn physical_incarnation(&self) -> Option<&str> {
        self.physical_incarnation.as_deref()
    }
}

pub fn azure_query_detail(detail: GovernanceProjection) -> String {
    match detail {
        GovernanceProjection::Identity => azure_query(),
        GovernanceProjection::ConfiguredLogRates => format!(
            "SELECT /* culprit */ {AZURE_COLUMNS},{},{} FROM {AZURE_RELATION} OPTION(MAXDOP 1)",
            log_rates::COLUMNS,
            log_rates::CLOCK
        ),
    }
}

fn azure_query() -> String {
    format!("SELECT /* culprit */ {AZURE_COLUMNS} FROM {AZURE_RELATION} OPTION(MAXDOP 1)")
}

/// The optional identity lookup stays inside the existing window batch. Azure permission gaps cannot erase an
/// otherwise readable Query Store population. No other platform parses an Azure-only catalog reference.
pub fn window_declaration(edition: i64) -> String {
    window_declaration_detail(edition, GovernanceProjection::Identity)
}

pub fn window_declaration_detail(edition: i64, detail: GovernanceProjection) -> String {
    if edition != AZURE_SQL_DATABASE_EDITION {
        return String::new();
    }
    let (declarations, assignments, fields) = match detail {
        GovernanceProjection::Identity => ("", "", String::new()),
        GovernanceProjection::ConfiguredLogRates => {
            (log_rates::declaration(), log_rates::assignment(), format!(",{}", log_rates::COLUMNS))
        }
    };
    // Both native IDs and the optional configuration come from the same selected row. A second row remains
    // an ambiguity witness; an independent limit change is not part of database-incarnation equality.
    format!(
        r#"DECLARE /* culprit */ @culprit_identity_rows bigint=0,
 @culprit_logical_database_guid varchar(36)=NULL,@culprit_physical_database_guid varchar(36)=NULL{declarations};
BEGIN TRY
 SELECT @culprit_identity_rows=COUNT_BIG(*),@culprit_logical_database_guid=MIN(native.incarnation),
  @culprit_physical_database_guid=MIN(native.physical_incarnation){assignments}
 FROM (SELECT TOP(2) {AZURE_COLUMNS}{fields} FROM {AZURE_RELATION}) native OPTION(MAXDOP 1);
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
 SET @culprit_identity_rows=0;
 SET @culprit_logical_database_guid=NULL;
 SET @culprit_physical_database_guid=NULL;
END CATCH;
"#
    )
}

pub fn window_columns_detail(edition: i64, detail: GovernanceProjection) -> String {
    let mut columns = window_columns(edition).to_owned();
    if edition == AZURE_SQL_DATABASE_EDITION && detail == GovernanceProjection::ConfiguredLogRates {
        columns.push_str(log_rates::columns());
    }
    columns
}

fn window_columns(edition: i64) -> &'static str {
    if edition == AZURE_SQL_DATABASE_EDITION {
        "DB_NAME() AS database_name,CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition,CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability,@culprit_identity_rows AS native_identity_rows,@culprit_logical_database_guid AS incarnation,@culprit_physical_database_guid AS physical_incarnation"
    } else {
        "DB_NAME() AS database_name,CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition,CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability,CAST(0 AS bigint) AS native_identity_rows,CAST(NULL AS varchar(36)) AS incarnation,CAST(NULL AS varchar(36)) AS physical_incarnation"
    }
}

#[cfg(test)]
mod log_rates_tests;

#[cfg(test)]
mod tests;
