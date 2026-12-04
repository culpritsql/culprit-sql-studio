use culprit_core::telemetry::CollectionStop;
use culprit_core::{Capability, Error, ErrorCode, ErrorDetail, MissingCapability, ServerInfo, message, t};

use crate::read::{NativeRead, boolean, one as query_one, optional_boolean, rows as query};

/// A principal name as a bracketed T-SQL identifier. Names come from the server and end up in fixes an administrator runs.
fn bracket(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}
use crate::value::Rec;

/// SERVERPROPERTY('EngineEdition') values that change what the server exposes.
pub(crate) const ENGINE_EDITION_AZURE_SQL_DATABASE: i64 = 5;
pub(crate) const ENGINE_EDITION_MANAGED_INSTANCE: i64 = 8;

const PROBE_SQL: &str = r#"
SELECT
  CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)) AS version,
  CAST(SERVERPROPERTY('ProductMajorVersion') AS nvarchar(16)) AS major,
  CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) AS edition,
  CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition,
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

#[derive(Clone, Debug, Default)]
pub(crate) struct QueryStoreState {
    pub(crate) actual: String,
    /// The supported public options and native layout, shared with retained Settings capture.
    pub(crate) options: Rec,
}

impl QueryStoreState {
    pub(crate) fn readable(&self) -> bool {
        crate::query_store::mode::ReadMode::from_native(&self.actual).is_some()
    }

    pub(crate) fn unavailable_message(&self) -> culprit_core::i18n::Message {
        culprit_core::message!(
            "provider.mssql.capability.query_store_state",
            state = &self.actual,
            native = &self.actual
        )
    }

    pub(crate) fn limited_history_message(&self) -> culprit_core::i18n::Message {
        culprit_core::message!("provider.mssql.capability.query_store_off", state = &self.actual, native = &self.actual)
    }
}

#[derive(Clone, Debug)]
pub(crate) enum QueryStoreProbe {
    UnsupportedVersion,
    Failed(Error),
    Present(QueryStoreState),
}

impl QueryStoreProbe {
    async fn read(client: &mut impl NativeRead, edition: i64, major: u32) -> Self {
        const FIRST_QUERY_STORE_MAJOR: u32 = 13;
        // Only boxed editions use the SQL Server release numbering. Unknown values still need a native read.
        if matches!(edition, 1..=4) && (1..FIRST_QUERY_STORE_MAJOR).contains(&major) {
            return Self::UnsupportedVersion;
        }
        match query_one(client, &crate::query_store::catalog_sql::options()).await {
            Ok(options) => Self::Present(QueryStoreState { actual: options.string("actual_state_desc"), options }),
            Err(error) => Self::Failed(query_store_read_error(error)),
        }
    }
}

/// Driver messages and hints can contain database and principal names. Retain only the classified cause.
fn query_store_read_error(error: Error) -> Error {
    let reason = match (error.code, error.detail) {
        (ErrorCode::PermissionDenied, _) => message!("provider.mssql.capability.query_store_unreadable"),
        (ErrorCode::Timeout, _) => message!("provider.mssql.capability.query_store_interrupted", cause = "timeout"),
        (ErrorCode::ConnectionFailed, _) => {
            message!("provider.mssql.capability.query_store_interrupted", cause = "connection")
        }
        (ErrorCode::AuthFailed, _) => message!("provider.mssql.capability.query_store_interrupted", cause = "login"),
        (_, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled))) => {
            message!("provider.mssql.capability.query_store_interrupted", cause = "cancelled")
        }
        (_, Some(ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))) => {
            message!("collection.cancellation_unconfirmed")
        }
        (_, Some(ErrorDetail::CollectionStopped(CollectionStop::SourceNotReady))) => {
            message!("collection.source_not_ready")
        }
        (_, Some(ErrorDetail::CollectionStopped(stop))) if stop != CollectionStop::InvalidPage => {
            message!("collection.source_stopped")
        }
        _ => message!("provider.mssql.capability.query_store_options"),
    };
    let mut safe = Error::new(error.code, reason).with_diagnostic_from(&error);
    safe.detail = error.detail;
    safe
}

#[derive(Clone, Debug)]
pub(crate) struct Probe {
    pub(crate) version: String,
    pub(crate) major: u32,
    pub(crate) edition: String,
    pub(crate) engine_edition: i64,
    pub(crate) database: String,
    pub(crate) data_bytes: Option<f64>,
    pub(crate) can_view_database_state: Option<bool>,
    pub(crate) can_view_server_state: Option<bool>,
    pub(crate) can_showplan: Option<bool>,
    pub(crate) can_view_definition: Option<bool>,
    pub(crate) login: String,
    pub(crate) user: String,
    pub(crate) started_at: Option<String>,
    pub(crate) query_store: QueryStoreProbe,
    /// Amazon RDS for SQL Server, which keeps its own `rdsadmin` database. Its server settings are a DB parameter
    /// group's, and sp_configure is refused.
    pub(crate) rds: bool,
}

impl Probe {
    pub(crate) fn is_azure_sql_database(&self) -> bool {
        self.engine_edition == ENGINE_EDITION_AZURE_SQL_DATABASE
    }

    pub(crate) fn platform(&self) -> Option<culprit_core::Platform> {
        use culprit_core::Platform;
        match self.engine_edition {
            ENGINE_EDITION_AZURE_SQL_DATABASE => Some(Platform::AzureSqlDatabase),
            ENGINE_EDITION_MANAGED_INSTANCE => Some(Platform::AzureSqlManagedInstance),
            _ if self.rds => Some(Platform::AmazonRds),
            _ => None,
        }
    }

    pub(crate) fn product(&self) -> String {
        if self.is_azure_sql_database() {
            return "Azure SQL Database".into();
        }
        if self.engine_edition == ENGINE_EDITION_MANAGED_INSTANCE {
            return "Azure SQL Managed Instance".into();
        }
        match self.major {
            17 => "SQL Server 2025".into(),
            16 => "SQL Server 2022".into(),
            15 => "SQL Server 2019".into(),
            14 => "SQL Server 2017".into(),
            13 => "SQL Server 2016".into(),
            12 => "SQL Server 2014".into(),
            0 => "SQL Server".into(),
            n => t!("provider.mssql.product.version", version = n.to_string()),
        }
    }

    /// Whether this login can read the database-scoped DMVs Culprit relies on.
    pub(crate) fn can_read_dmvs(&self) -> bool {
        self.can_view_database_state == Some(true) || self.can_view_server_state == Some(true)
    }

    pub(crate) fn missing_dmv_capability(
        &self,
        capability: Capability,
        denial: culprit_core::i18n::Message,
    ) -> MissingCapability {
        if !self.can_read_dmvs() && (self.can_view_database_state.is_none() || self.can_view_server_state.is_none()) {
            MissingCapability::new(capability, permission_unknown("VIEW DATABASE STATE / VIEW SERVER STATE"))
        } else {
            MissingCapability::sql(capability, denial, self.grant_hint())
        }
    }

    /// Current table-type projection uses JSON grammar introduced by SQL Server 2016. Managed Azure variants
    /// expose that grammar independently of the boxed product major version. This says nothing about permissions.
    pub(crate) fn supports_current_type_schema(&self) -> bool {
        supports_current_type_schema(self.engine_edition, self.major)
    }

    /// The exact statement an administrator should run to unlock the monitoring views.
    pub(crate) fn grant_hint(&self) -> String {
        monitoring_grant(self.engine_edition, self.major, &self.login, &self.user)
    }

    pub(crate) fn query_store_readable(&self) -> bool {
        matches!(&self.query_store, QueryStoreProbe::Present(qs) if qs.readable())
    }
}

pub(crate) fn permission_unknown(permission: &'static str) -> culprit_core::i18n::Message {
    message!("provider.mssql.capability.permission_unknown", permission = permission)
}

pub(crate) fn monitoring_grant(edition: i64, major: u32, login: &str, user: &str) -> String {
    if edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
        return format!("GRANT VIEW DATABASE STATE TO {};", bracket(user));
    }
    if major >= 16 {
        return format!("GRANT VIEW SERVER PERFORMANCE STATE TO {};", bracket(login));
    }
    format!("GRANT VIEW SERVER STATE TO {};", bracket(login))
}

pub(crate) async fn run(client: &mut impl NativeRead) -> culprit_core::Result<Probe> {
    let r = query_one(client, PROBE_SQL).await?;
    let started_at = query(client, START_TIME_SQL)
        .await
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .and_then(|r| r.str("started_at"));
    let version = r.string("version");
    // Early SQL Server 2014 builds expose ProductVersion but not ProductMajorVersion.
    let major = r
        .str("major")
        .as_deref()
        .or_else(|| version.split_once('.').map(|(major, _)| major))
        .and_then(|major| major.parse().ok())
        .unwrap_or(0);
    let engine_edition = r.f64("engine_edition").unwrap_or(0.0) as i64;
    let query_store = QueryStoreProbe::read(client, engine_edition, major).await;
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
        rds: boolean(&r, "rds")?,
    })
}

/// What a login can be expected to read, before collecting anything.
pub(crate) fn expected_capabilities(p: &Probe) -> (Vec<Capability>, Vec<MissingCapability>) {
    let mut have = Vec::new();
    let mut missing = Vec::new();
    let grant = p.grant_hint();
    let dmv = p.can_read_dmvs();

    match &p.query_store {
        QueryStoreProbe::Present(qs) if qs.readable() && dmv => have.push(Capability::QueryStore),
        QueryStoreProbe::Present(qs) if qs.readable() => missing.push(p.missing_dmv_capability(
            Capability::QueryStore,
            culprit_core::message!("provider.mssql.capability.query_store_unreadable"),
        )),
        QueryStoreProbe::Present(qs) => missing.push(MissingCapability::sql(
            Capability::QueryStore,
            qs.unavailable_message(),
            "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);",
        )),
        QueryStoreProbe::UnsupportedVersion => missing.push(MissingCapability::new(
            Capability::QueryStore,
            message!("provider.mssql.capability.query_store_missing"),
        )),
        QueryStoreProbe::Failed(error) => {
            missing.push(if error.code == ErrorCode::PermissionDenied {
                MissingCapability::sql(Capability::QueryStore, error.message_source(), grant.clone())
            } else {
                MissingCapability::new(Capability::QueryStore, error.message_source())
            });
        }
    }
    if !p.query_store_readable() && dmv {
        have.push(Capability::PlanCache);
    }

    let dmv_backed = [
        Capability::TableStats,
        Capability::IndexUsage,
        Capability::MissingIndexes,
        Capability::WaitStats,
        Capability::Sessions,
    ];
    for capability in dmv_backed {
        if dmv {
            have.push(capability);
            continue;
        }
        missing.push(
            p.missing_dmv_capability(capability, culprit_core::message!("provider.mssql.capability.no_server_state")),
        );
    }
    have.push(Capability::Statistics);
    if dmv {
        have.push(Capability::QueryPlans);
    }
    if p.is_azure_sql_database() && dmv {
        have.push(Capability::ResourceUsage);
    }
    match p.can_showplan {
        Some(true) => have.push(Capability::Showplan),
        Some(false) => missing.push(MissingCapability::sql(
            Capability::Showplan,
            culprit_core::message!("provider.mssql.capability.no_showplan"),
            format!("GRANT SHOWPLAN TO {};", bracket(&p.user)),
        )),
        None => missing.push(MissingCapability::new(Capability::Showplan, permission_unknown("SHOWPLAN"))),
    }
    (have, missing)
}

pub(crate) fn server_info(
    p: &Probe,
    capabilities: Vec<Capability>,
    missing: Vec<MissingCapability>,
    engine: culprit_core::ResolvedEngine,
) -> ServerInfo {
    ServerInfo {
        engine: culprit_core::engine_ids::MSSQL,
        product: p.product(),
        version: p.version.clone(),
        edition: Some(p.edition.clone()).filter(|e| !e.is_empty()),
        cloud: p.platform().map(|c| c.label_in(engine.spec()).to_string()),
        platform: p.platform(),
        database: p.database.clone(),
        database_size_bytes: p.data_bytes,
        started_at: p.started_at.clone(),
        read_only_session: false,
        capabilities,
        missing,
    }
}

/// SQL grammar capability from the already-observed native platform, independent of permissions or role.
pub(crate) fn supports_current_type_schema(edition: i64, major: u32) -> bool {
    const FIRST_JSON_MAJOR: u32 = 13;
    major >= FIRST_JSON_MAJOR || matches!(edition, ENGINE_EDITION_AZURE_SQL_DATABASE | ENGINE_EDITION_MANAGED_INSTANCE)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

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
            rds,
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
        assert_eq!(probe(2, true).platform(), Some(culprit_core::Platform::AmazonRds));
        assert_eq!(probe(3, false).platform(), None);
        assert_eq!(
            probe(ENGINE_EDITION_AZURE_SQL_DATABASE, false).platform(),
            Some(culprit_core::Platform::AzureSqlDatabase)
        );
        assert_eq!(probe(2, true).product(), "SQL Server 2022");
    }

    #[test]
    fn principal_names_cannot_break_out_of_the_grant() {
        assert_eq!(bracket("app]; DROP LOGIN sa; --"), "[app]]; DROP LOGIN sa; --]");
        assert_eq!(format!("GRANT SHOWPLAN TO {};", bracket("reader")), "GRANT SHOWPLAN TO [reader];");
    }

    #[test]
    fn native_secondary_capture_uses_query_store_instead_of_falling_back_to_the_local_cache() {
        let mut source = probe(ENGINE_EDITION_AZURE_SQL_DATABASE, false);
        source.query_store = QueryStoreProbe::Present(QueryStoreState {
            actual: "READ_CAPTURE_SECONDARY".into(),
            options: Rec::default(),
        });
        assert!(source.query_store_readable());
        let (available, missing) = expected_capabilities(&source);
        assert!(available.contains(&Capability::QueryStore));
        assert!(!available.contains(&Capability::PlanCache));
        assert!(!missing.iter().any(|missing| missing.capability == Capability::QueryStore));

        let QueryStoreProbe::Present(qs) = &mut source.query_store else { unreachable!() };
        qs.actual = "FUTURE_MODE".into();
        assert!(!source.query_store_readable());
        let (available, missing) = expected_capabilities(&source);
        assert!(!available.contains(&Capability::QueryStore));
        assert!(available.contains(&Capability::PlanCache));
        assert!(missing.iter().any(|missing| missing.capability == Capability::QueryStore));
    }
}
