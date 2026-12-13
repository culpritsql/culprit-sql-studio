pub use crate::platform::{
    ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE, supports_current_type_schema,
};
use crate::platform::{PlatformCapabilities, query_store_catalog_possible};
use crate::probe::query_store_read_error;
pub use crate::probe::{
    Probe, QueryStoreProbe, QueryStoreState, expected_capabilities, monitoring_grant, permission_unknown, server_info,
};
use crate::row::optional_boolean;
use crate::session::{SqlServerSession, one as query_one, rows as query};
const PROBE_SQL: &str = r#"
SELECT
  CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)) AS version,
  CAST(SERVERPROPERTY('ProductMajorVersion') AS nvarchar(16)) AS major,
  CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) AS edition,
  CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition,
  CAST(@@VERSION AS nvarchar(300)) AS version_banner,
  CAST(DATABASEPROPERTYEX(DB_NAME(),'Edition') AS nvarchar(128)) AS database_edition,
  CAST(DATABASEPROPERTYEX(DB_NAME(),'Updateability') AS nvarchar(32)) AS updateability,
  DB_NAME() AS database_name,
  (SELECT CAST(SUM(CAST(size AS bigint)) * 8192 AS bigint) FROM sys.database_files WHERE type = 0) AS data_bytes,
  HAS_PERMS_BY_NAME(NULL, 'DATABASE', 'VIEW DATABASE STATE') AS can_view_database_state,
  HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE') AS can_view_server_state,
  HAS_PERMS_BY_NAME(NULL, 'DATABASE', 'SHOWPLAN') AS can_showplan,
  HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION') AS can_view_definition,
  SUSER_SNAME() AS login_name,
  USER_NAME() AS user_name,
  CASE WHEN DB_ID(N'rdsadmin') IS NOT NULL THEN 1 ELSE 0 END AS rds
"#;

const START_TIME_SQL: &str = "SELECT CONVERT(varchar(19), DATEADD(minute, DATEDIFF(minute, GETDATE(), GETUTCDATE()), sqlserver_start_time), 126) + 'Z' AS started_at FROM sys.dm_os_sys_info";

async fn read_query_store(client: &mut impl SqlServerSession, edition: i64, major: u32) -> QueryStoreProbe {
    if !query_store_catalog_possible(edition, major) {
        return QueryStoreProbe::UnsupportedVersion;
    }
    match query_one(client, &crate::query_store::reads::catalog_sql::options()).await {
        Ok(options) => {
            QueryStoreProbe::Present(QueryStoreState { actual: options.string("actual_state_desc"), options })
        }
        Err(error) => QueryStoreProbe::Failed(query_store_read_error(error)),
    }
}
pub async fn run(client: &mut impl SqlServerSession) -> culprit_model::Result<Probe> {
    let r = query_one(client, PROBE_SQL).await?;
    let started_at = query(client, START_TIME_SQL)
        .await
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .and_then(|r| r.str("started_at"));
    let version = r.string("version");
    let capabilities = PlatformCapabilities::from_probe(&r, &version)?;
    let major = capabilities.version.major;
    let engine_edition = i64::from(capabilities.version.edition);
    let query_store = read_query_store(client, engine_edition, major).await;
    Ok(Probe {
        version,
        major,
        edition: r.string("edition"),
        engine_edition,
        database: r.string("database_name"),
        data_bytes: r.f64("data_bytes"),
        can_view_database_state: optional_boolean(&r, "can_view_database_state")?,
        can_view_server_state: optional_boolean(&r, "can_view_server_state")?,
        can_showplan: optional_boolean(&r, "can_showplan")?,
        can_view_definition: optional_boolean(&r, "can_view_definition")?,
        login: r.string("login_name"),
        user: r.string("user_name"),
        started_at,
        query_store,
        deployment: capabilities.deployment,
    })
}
