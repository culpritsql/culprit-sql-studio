use crate::read::{NativeRead, one as query_one, optional_boolean, rows as query};
pub(crate) use culprit_mssql_knowledge::platform::{
    ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE, supports_current_type_schema,
};
use culprit_mssql_knowledge::platform::{PlatformCapabilities, query_store_catalog_possible};
use culprit_mssql_knowledge::probe::query_store_read_error;
pub(crate) use culprit_mssql_knowledge::probe::{
    Probe, QueryStoreProbe, QueryStoreState, expected_capabilities, monitoring_grant, permission_unknown, server_info,
};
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

async fn read_query_store(client: &mut impl NativeRead, edition: i64, major: u32) -> QueryStoreProbe {
    if !query_store_catalog_possible(edition, major) {
        return QueryStoreProbe::UnsupportedVersion;
    }
    match query_one(client, &crate::query_store::catalog_sql::options()).await {
        Ok(options) => QueryStoreProbe::Present(QueryStoreState {
            actual: options.string("actual_state_desc"),
            options: options.into_native(),
        }),
        Err(error) => QueryStoreProbe::Failed(query_store_read_error(error)),
    }
}
pub(crate) async fn run(client: &mut impl NativeRead) -> culprit_model::Result<Probe> {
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use culprit_model::Capability;
    use culprit_mssql_knowledge::platform::Deployment;

    pub(crate) fn probe(engine_edition: i64, rds: bool) -> Probe {
        Probe {
            version: "16.0.4135.4".into(),
            major: 16,
            edition: "Standard Edition (64-bit)".into(),
            engine_edition,
            database: "shop".into(),
            data_bytes: None,
            can_view_database_state: Some(true),
            can_view_server_state: Some(false),
            can_showplan: Some(true),
            can_view_definition: Some(true),
            login: "admin".into(),
            user: "dbo".into(),
            started_at: None,
            query_store: QueryStoreProbe::Failed(crate::read::invalid_data()),
            deployment: Deployment::from_observation(engine_edition, None, rds, None),
        }
    }

    #[test]
    fn table_type_catalog_grammar_follows_observed_native_support() {
        for major in [0, 11, 12, 13, 16, 17] {
            let mut boxed = probe(2, false);
            boxed.major = major;
            assert_eq!(boxed.supports_current_type_schema(), major >= 13);
            for edition in [ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE] {
                let mut managed = probe(edition, false);
                managed.major = major;
                assert!(managed.supports_current_type_schema());
            }
        }
    }

    // RDS keeps its rdsadmin database; its settings live in a DB parameter group, so the cloud has to be known.
    #[test]
    fn rds_is_told_apart_from_a_server_you_manage() {
        assert_eq!(probe(2, true).platform(), Some(culprit_model::Platform::AmazonRds));
        assert_eq!(probe(3, false).platform(), None);
        assert_eq!(
            probe(ENGINE_EDITION_AZURE_SQL_DATABASE, false).platform(),
            Some(culprit_model::Platform::AzureSqlDatabase)
        );
        assert_eq!(probe(2, true).product(), "SQL Server 2022");
    }

    #[test]
    fn native_secondary_capture_uses_query_store_instead_of_falling_back_to_the_local_cache() {
        let mut source = probe(ENGINE_EDITION_AZURE_SQL_DATABASE, false);
        source.query_store = QueryStoreProbe::Present(QueryStoreState {
            actual: "READ_CAPTURE_SECONDARY".into(),
            options: Default::default(),
        });
        assert!(source.query_store_readable());
        let (available, missing) = expected_capabilities(&source);
        assert!(available.contains(&Capability::IntervalHistory));
        assert!(!available.contains(&Capability::PlanCache));
        assert!(!missing.iter().any(|missing| missing.capability == Capability::IntervalHistory));

        let QueryStoreProbe::Present(qs) = &mut source.query_store else { unreachable!() };
        qs.actual = "FUTURE_MODE".into();
        assert!(!source.query_store_readable());
        let (available, missing) = expected_capabilities(&source);
        assert!(!available.contains(&Capability::IntervalHistory));
        assert!(available.contains(&Capability::PlanCache));
        assert!(missing.iter().any(|missing| missing.capability == Capability::IntervalHistory));
    }
}
