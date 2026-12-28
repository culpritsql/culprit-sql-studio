//! Server identity, capabilities, posture and probe queries owned by PostgreSQL Knowledge.
use crate::family::{MIN_GENERIC_VERSION, QuotedRelation, elevated_sql, iso_seconds};
use crate::row_helpers::{flag, number, opt_text, string};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::{Capability, Engine, MissingCapability, Platform, Profile, ServerInfo};
use culprit_protocol::NativeRow;

use culprit_model::{AdviceIdentifierQuote, AdviceSql};
use culprit_postgres_portable::advice_fragments as advice;

const STATEMENTS_LIBRARY: &str = "pg_stat_statements";
const CREATE_STATEMENTS_EXTENSION: &str = advice::CREATE_STATEMENTS_EXTENSION.as_str();

fn grant(permission: culprit_model::AdviceFragment, role: &str) -> AdviceSql {
    let mut statement = AdviceSql::builder();
    statement.fragment(permission).identifier(role, AdviceIdentifierQuote::Engine).fragment(advice::family::SEMICOLON);
    statement.build()
}

pub fn generic_plan(version: u32) -> culprit_model::Result<culprit_protocol::GenericExplain> {
    use culprit_model::{Error, ErrorCode, t};
    crate::family::generic_explain_mode(version).ok_or_else(|| {
        Error::new(ErrorCode::Unsupported, t!("provider.postgres.error.generic_old_version"))
            .with_hint(t!("provider.pgwire.error.generic_old_version_hint"))
    })
}

pub fn actual_plan(statement: &str) -> String {
    crate::family::session::planner::actual(statement, "BUFFERS")
}

pub const VERSION_SQL: &str = "SELECT version() AS build";
/// Names a primary over a restart, for a lost read: the cluster, and the timeline that it writes. Two servers can't run on
/// one data directory, and a promoted standby starts a timeline of its own. A server in recovery has no name, because its
/// primary and the other standbys have the same cluster and timeline. Aurora has none either: its instances share one
/// storage, and nothing documents a new timeline after a failover. Every login may read this, unless somebody revoked it.
pub const SAME_SERVER: &str = "CASE WHEN pg_catalog.pg_is_in_recovery() OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE proname OPERATOR(pg_catalog.=) 'aurora_version') THEN NULL \
     ELSE pg_catalog.concat((pg_catalog.pg_control_system()).system_identifier,':',\
     pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()),1,8)) END";
pub const DATABASE_FROZEN_XID_AGE_SQL: &str =
    "SELECT age(datfrozenxid) AS age FROM pg_database WHERE datname = current_database()";

pub const MIN_UNENCRYPTED_SESSIONS_VERSION: u32 = 90_500;
pub const MIN_STATEMENTS_INFO_VERSION: u32 = 140_000;

/// What the probe learned about the server, shared by every collector.
pub struct Probe {
    pub owner: Engine,
    pub version_num: u32,
    pub version: String,
    pub timescale_version: Option<String>,
    pub timescale_schema: Option<String>,
    pub database: String,
    pub size_bytes: Option<f64>,
    pub started_at: Option<String>,
    pub now: String,
    pub user: String,
    pub privileged: bool,
    pub platform: Option<Platform>,
    pub statements: StatementsAccess,
    /// The server already loads pg_stat_statements (shared_preload_libraries), so it has been recording all along and
    /// only the extension's view is missing.
    pub preloaded: Option<bool>,
    /// This login can create the extension (superuser, a cloud admin role, or CREATE on the database).
    pub can_create_extension: bool,
    /// The server is a standby replaying another's WAL (`pg_is_in_recovery()`): its usage counters count only the reads
    /// run on it.
    pub standby: bool,
    /// The login can do more than read statistics: it doesn't plan while another role's code is in reach.
    pub elevated: bool,
}

/// One extension observation keeps the cumulative count with the reset that owns it.
pub struct StatementInfo {
    pub reset_at: culprit_model::UtcInstant,
    pub eviction_rounds: Option<culprit_model::Counter>,
}

impl StatementInfo {
    fn decode(row: &impl NativeRow) -> Option<Self> {
        let reset_at = culprit_model::UtcInstant::parse(row.value("reset")??).ok()?;
        let eviction_rounds = row
            .value("dealloc")
            .flatten()
            .and_then(culprit_model::Counter::parse_i64)
            .and_then(culprit_model::Counter::from_i64);
        Some(Self { reset_at, eviction_rounds })
    }
}

pub enum StatementsAccess {
    Usable { relation: QuotedRelation, info: culprit_model::Result<Option<StatementInfo>>, parallel_workers: bool },
    NotInstalled,
    NotLoaded(String),
    Failed(String),
}

impl Probe {
    pub fn product(&self) -> String {
        let short = self.version.split_whitespace().next().unwrap_or(&self.version);
        match &self.timescale_version {
            Some(version) => format!("TimescaleDB {version} (PostgreSQL {short})"),
            None => format!("PostgreSQL {short}"),
        }
    }

    pub fn generic_plans(&self) -> bool {
        self.version_num >= MIN_GENERIC_VERSION
    }

    pub fn statements_usable(&self) -> bool {
        matches!(self.statements, StatementsAccess::Usable { .. })
    }

    pub fn server_info(&self) -> ServerInfo {
        let mut capabilities = vec![
            Capability::TableStats,
            Capability::IndexUsage,
            Capability::Statistics,
            Capability::Sessions,
            Capability::EstimatedPlans,
        ];
        let mut missing = Vec::new();
        match &self.statements {
            StatementsAccess::Usable { .. } => capabilities.push(Capability::StatementStats),
            StatementsAccess::NotInstalled => missing.push(self.statements_missing(
                Capability::StatementStats,
                culprit_model::message!("provider.postgres.capability.statements.not_installed"),
            )),
            StatementsAccess::NotLoaded(message) => missing.push(self.statements_missing(
                Capability::StatementStats,
                culprit_model::message!("provider.postgres.capability.statements.not_loaded", error = message),
            )),
            StatementsAccess::Failed(message) => missing.push(MissingCapability::sql(
                Capability::StatementStats,
                culprit_model::message!("provider.postgres.capability.statements.failed", error = message),
                grant(advice::GRANT_READ_STATS, &self.user),
            )),
        }
        if self.generic_plans() {
            capabilities.push(Capability::GenericPlans);
            if self.statements_usable() {
                capabilities.push(Capability::QueryPlans);
            } else {
                missing.push(self.statements_missing(
                    Capability::QueryPlans,
                    culprit_model::message!("provider.postgres.capability.plans.no_statements"),
                ));
            }
        } else {
            let reason = culprit_model::message!(
                "provider.postgres.capability.generic_plans.old_version",
                version = self.version.split_whitespace().next().unwrap_or(&self.version)
            );
            let fix = culprit_model::message!("provider.postgres.capability.generic_plans.upgrade");
            missing.push(MissingCapability::new(Capability::GenericPlans, reason.clone()).with_fix(fix.clone()));
            missing.push(MissingCapability::new(Capability::QueryPlans, reason).with_fix(fix));
        }
        if self.privileged {
            capabilities.push(Capability::WaitStats);
        } else {
            missing.push(MissingCapability::sql(
                Capability::WaitStats,
                culprit_model::message!("provider.postgres.capability.waits.hidden"),
                grant(advice::GRANT_MONITOR, &self.user),
            ));
        }
        ServerInfo {
            engine: culprit_postgres_portable::ID,
            product: self.product(),
            version: self.version.clone(),
            edition: None,
            cloud: self.platform.map(|p| p.label_in(self.owner.spec()).to_string()),
            platform: self.platform,
            database: self.database.clone(),
            database_size_bytes: self.size_bytes,
            started_at: self.started_at.clone(),
            read_only_session: true,
            capabilities,
            missing,
        }
    }

    fn statements_missing(&self, capability: Capability, reason: Message) -> MissingCapability {
        let missing = MissingCapability::new(capability, reason).with_fix(self.statements_fix());
        if self.preloaded != Some(true) || !matches!(self.statements, StatementsAccess::NotInstalled) {
            return missing;
        }
        let mut detail = Vec::new();
        if !self.can_create_extension {
            detail.push(culprit_model::message!("provider.postgres.capability.statements.create_permission"));
        }
        detail.push(culprit_model::message!("provider.postgres.capability.statements.preloaded"));
        missing.with_action(
            AdviceSql::from_fragment(advice::CREATE_STATEMENTS_EXTENSION),
            Some(Message::paragraph(detail)),
        )
    }

    fn statements_fix(&self) -> Message {
        if self.preloaded == Some(true) {
            let create = if self.can_create_extension {
                culprit_model::message!(
                    "provider.postgres.capability.statements.create",
                    sql = MessageValue::word(CREATE_STATEMENTS_EXTENSION)
                )
            } else {
                culprit_model::message!(
                    "provider.postgres.capability.statements.create_as_admin",
                    sql = MessageValue::word(CREATE_STATEMENTS_EXTENSION)
                )
            };
            return Message::paragraph(vec![
                create,
                culprit_model::message!("provider.postgres.capability.statements.preloaded"),
            ]);
        }
        if self.preloaded.is_none() {
            return culprit_model::message!("provider.postgres.capability.statements.preload_unknown");
        }
        self.platform.and_then(|platform| preload_advice(platform, self.owner.spec())).unwrap_or_else(|| {
            culprit_model::message!(
                "provider.postgres.capability.statements.restart",
                sql = MessageValue::word(CREATE_STATEMENTS_EXTENSION)
            )
        })
    }
}

/// Only a confirmed missing preload can reach this advice. Managed services own
/// the restart procedure and some already load the library for every database.
fn preload_advice(platform: Platform, profile: &Profile) -> Option<Message> {
    let library = STATEMENTS_LIBRARY;
    Some(match platform {
        Platform::AmazonRds | Platform::AmazonAurora => {
            culprit_model::message!("model.platform.preload.parameter_group", library = library)
        }
        Platform::AzureDatabase => culprit_model::message!("model.platform.preload.azure_database", library = library),
        Platform::GoogleCloudSql | Platform::Neon | Platform::Supabase => {
            culprit_model::message!(
                "model.platform.preload.preloaded",
                library = library,
                platform = platform.label_in(profile)
            )
        }
        Platform::GoogleAlloyDb => culprit_model::message!("model.platform.preload.google_alloydb", library = library),
        Platform::TigerData => culprit_model::message!("model.platform.preload.tiger_data", library = library),
        Platform::AzureSqlDatabase | Platform::AzureSqlManagedInstance | Platform::MariaDbCloud => return None,
    })
}

pub fn probe_sql() -> String {
    format!(
        "SELECT current_setting('server_version_num') AS version_num,
                current_setting('server_version') AS version,
                (SELECT extversion FROM pg_extension WHERE extname = 'timescaledb') AS timescale_version,
                (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
                  WHERE e.extname = 'timescaledb') AS timescale_schema,
                current_database() AS database,
                pg_database_size(current_database()) AS size_bytes,
                {started} AS started_at,
                {now} AS now,
                current_user AS username,
                (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
                  OR pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') AS privileged,
                (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
                  WHERE e.extname = 'pg_stat_statements') AS pgss_schema,
                (SELECT count(*) = 2 FROM pg_catalog.pg_extension e
                   JOIN pg_catalog.pg_class c ON c.relnamespace = e.extnamespace AND c.relname = 'pg_stat_statements'
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
                   WHERE e.extname = 'pg_stat_statements' AND NOT a.attisdropped
                     AND a.attname IN ('parallel_workers_to_launch', 'parallel_workers_launched')) AS pgss_workers,
                (SELECT string_agg(DISTINCT split_part(name, '.', 1), ',') FROM pg_settings
                  WHERE name ~ '^(rds|azure|cloudsql|alloydb|neon)\\.') AS cloud_settings,
                EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'aurora_version') AS aurora,
                'pg_stat_statements' = ANY (string_to_array(replace((SELECT setting FROM pg_settings WHERE name = 'shared_preload_libraries'), ' ', ''), ',')) AS preloaded,
                (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
                  OR EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname IN ('rds_superuser', 'azure_pg_admin', 'cloudsqlsuperuser')
                               AND pg_has_role(current_user, r.oid, 'MEMBER'))
                  OR has_database_privilege(current_database(), 'CREATE') AS can_create_extension,
                pg_is_in_recovery() AS in_recovery,
                {elevated} AS elevated",
        started = iso_seconds("pg_postmaster_start_time()"),
        elevated = elevated_sql(),
        now = iso_seconds("now()"),
    )
}

pub struct DecodedProbe {
    pub probe: Probe,
    pub pgss_schema: Option<String>,
    pub pgss_workers: bool,
}

pub fn decode_probe(row: &impl NativeRow, spec_host: &str, owner: Engine) -> DecodedProbe {
    let version_num = number(row, "version_num").unwrap_or(0.0) as u32;
    let platform = detect_platform(&string(row, "cloud_settings"), flag(row, "aurora"), spec_host);
    let probe = Probe {
        owner,
        version_num,
        version: string(row, "version"),
        timescale_version: opt_text(row, "timescale_version"),
        timescale_schema: opt_text(row, "timescale_schema"),
        database: string(row, "database"),
        size_bytes: number(row, "size_bytes"),
        started_at: opt_text(row, "started_at"),
        now: string(row, "now"),
        user: string(row, "username"),
        privileged: flag(row, "privileged"),
        platform,
        statements: StatementsAccess::NotInstalled,
        preloaded: opt_text(row, "preloaded").map(|_| flag(row, "preloaded")),
        can_create_extension: flag(row, "can_create_extension"),
        standby: flag(row, "in_recovery"),
        elevated: flag(row, "elevated"),
    };
    DecodedProbe { probe, pgss_schema: opt_text(row, "pgss_schema"), pgss_workers: flag(row, "pgss_workers") }
}

pub fn ensure_postgres(build: &str) -> culprit_model::Result<()> {
    crate::family::require_member(crate::family::FamilyMember::Postgres, build).map(|_| ())
}

pub fn statements_relation(schema: &str, profile: &Profile) -> culprit_model::Result<QuotedRelation> {
    QuotedRelation::qualified(profile, schema, STATEMENTS_LIBRARY)
}

pub fn statements_info_relation(schema: &str, profile: &Profile) -> culprit_model::Result<QuotedRelation> {
    QuotedRelation::qualified(profile, schema, "pg_stat_statements_info")
}

pub fn statements_access_sql(relation: &QuotedRelation) -> String {
    format!("SELECT 1 FROM {relation} LIMIT 1")
}

pub fn statements_info_sql(info_relation: &QuotedRelation, version_num: u32) -> Option<String> {
    (version_num >= MIN_STATEMENTS_INFO_VERSION).then(|| {
        format!(
            "SELECT {} AS reset, dealloc::text AS dealloc FROM {info_relation}",
            crate::family::iso_micros("stats_reset")
        )
    })
}

pub async fn probe(
    client: &mut impl culprit_protocol::text_query::QueryRead,
    spec_host: &str,
    owner: culprit_model::Engine,
) -> culprit_model::Result<Probe> {
    let build = culprit_protocol::text_query::query_one(client, VERSION_SQL)
        .await?
        .ok_or_else(|| culprit_model::Error::internal(culprit_model::t!("provider.postgres.error.probe_no_version")))?;
    ensure_postgres(&build.string("build"))?;
    let row = culprit_protocol::text_query::query_one(client, &probe_sql())
        .await?
        .ok_or_else(|| culprit_model::Error::internal(culprit_model::t!("provider.postgres.error.probe_empty")))?;
    let mut decoded = decode_probe(&row, spec_host, owner);
    if let Some(schema) = decoded.pgss_schema {
        decoded.probe.statements =
            statements_access(client, &schema, decoded.probe.version_num, decoded.pgss_workers, owner.spec()).await;
    }
    Ok(decoded.probe)
}

async fn statements_access(
    client: &mut impl culprit_protocol::text_query::QueryRead,
    schema: &str,
    version_num: u32,
    parallel_workers: bool,
    profile: &culprit_model::Profile,
) -> StatementsAccess {
    let relation = match statements_relation(schema, profile) {
        Ok(relation) => relation,
        Err(error) => return StatementsAccess::Failed(error.message),
    };
    let info_relation = match statements_info_relation(schema, profile) {
        Ok(relation) => relation,
        Err(error) => return StatementsAccess::Failed(error.message),
    };
    if let Err(e) = client.query(&statements_access_sql(&relation), 1).await {
        return classify_statement_access_failure(e);
    }
    let info = match statements_info_sql(&info_relation, version_num) {
        Some(sql) => if_offered(culprit_protocol::text_query::query_one(client, &sql).await)
            .map(|row| row.as_ref().and_then(StatementInfo::decode)),
        None => Ok(None),
    };
    StatementsAccess::Usable { relation, info, parallel_workers }
}

/// A view that this server doesn't have isn't a failed read. Aurora refuses the WAL counters, and an upgraded server keeps
/// its old pg_stat_statements, without the second view, until somebody updates the extension.
pub(crate) fn if_offered<T>(read: culprit_model::Result<Option<T>>) -> culprit_model::Result<Option<T>> {
    use culprit_model::error::DatabaseCode;
    let unknown_to_the_server = |error: &culprit_model::Error| {
        let state = error.diagnostic().and_then(|d| d.native_code());
        // Undefined table, undefined function, and feature not supported.
        state.is_some() && ["42P01", "42883", "0A000"].iter().any(|code| state == DatabaseCode::sql_state(code))
    };
    match read {
        Err(error) if unknown_to_the_server(&error) => Ok(None),
        read => read,
    }
}

fn classify_statement_access_failure(error: culprit_model::Error) -> StatementsAccess {
    use culprit_model::error::DatabaseCode;
    let state = error.diagnostic().and_then(|d| d.native_code());
    if state.is_some_and(|code| Some(code) == DatabaseCode::sql_state("55000")) {
        StatementsAccess::NotLoaded(error.message)
    } else {
        StatementsAccess::Failed(error.message)
    }
}

pub fn unencrypted_sessions_supported(version_num: u32) -> bool {
    version_num >= MIN_UNENCRYPTED_SESSIONS_VERSION
}

/// A scan keeps its primary and other readers open while the server reader runs.
/// Use the same application boundary as the connection and wait samples. The PID
/// check also excludes this reader if its startup label was changed.
pub fn unencrypted_sessions_sql(version_num: u32) -> String {
    let client = if version_num >= 100_000 {
        "a.backend_type = 'client backend'"
    } else {
        "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_replication AS r WHERE r.pid = a.pid)"
    };
    let (gss_join, gss_filter) = if version_num >= 120_000 {
        ("LEFT JOIN pg_catalog.pg_stat_gssapi AS g ON g.pid = a.pid", "AND COALESCE(g.encrypted, FALSE) IS FALSE")
    } else {
        ("", "")
    };
    format!(
        "SELECT COUNT(*)::bigint AS unencrypted_sessions
           FROM pg_catalog.pg_stat_activity AS a
           JOIN pg_catalog.pg_stat_ssl AS s ON s.pid = a.pid
           {gss_join}
          WHERE a.datname = pg_catalog.current_database()
            AND {client}
            AND a.pid <> pg_catalog.pg_backend_pid()
            AND a.application_name IS DISTINCT FROM 'culprit'
            AND a.client_addr IS NOT NULL
            AND s.ssl IS FALSE
            {gss_filter}"
    )
}

/// The managed service from what the server says about itself (its settings' prefixes, Aurora's own function), else
/// from the host name.
pub fn detect_platform(settings: &str, aurora: bool, host: &str) -> Option<Platform> {
    let host = host.to_ascii_lowercase();
    let has = |prefix: &str| settings.split(',').any(|s| s == prefix);
    Some(if aurora {
        Platform::AmazonAurora
    } else if has("rds") || host.ends_with(".rds.amazonaws.com") {
        Platform::AmazonRds
    } else if has("azure") || host.ends_with(".postgres.database.azure.com") {
        Platform::AzureDatabase
    } else if has("alloydb") {
        Platform::GoogleAlloyDb
    } else if has("cloudsql") {
        Platform::GoogleCloudSql
    } else if has("neon") || host.ends_with(".neon.tech") {
        Platform::Neon
    } else if host.ends_with(".tsdb.cloud.timescale.com") || host.ends_with(".tsdb.forge.timescale.com") {
        Platform::TigerData
    } else if host.contains("supabase.co") || host.contains("supabase.com") {
        Platform::Supabase
    } else {
        return None;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_info_keeps_exact_rounds_only_with_the_observed_reset() {
        let decode = |reset: &str, count: Option<&str>| {
            StatementInfo::decode(&culprit_protocol::text_query::Row::from_fields([
                ("reset".into(), Some(reset.into())),
                ("dealloc".into(), count.map(str::to_owned)),
            ]))
        };
        let reset = "2026-03-01T10:00:00.123456Z";
        for count in ["0", "9007199254740993", "9223372036854775807"] {
            let info = decode(reset, Some(count)).unwrap();
            assert_eq!(info.reset_at.as_str(), reset);
            assert_eq!(info.eviction_rounds.unwrap().to_string(), count);
        }
        for count in [None, Some("-1"), Some("1.5"), Some("NaN"), Some("9223372036854775808")] {
            assert!(decode(reset, count).unwrap().eviction_rounds.is_none());
        }
        assert!(decode("invalid", Some("1")).is_none());
    }

    #[test]
    fn statement_info_reads_reset_and_deallocation_together_in_the_quoted_schema() {
        let profile = &culprit_postgres_portable::PROFILE;
        for (schema, expected) in [("my schema", r#""my schema""#), (r#"ops "one""#, r#""ops ""one""""#)] {
            let relation = statements_info_relation(schema, profile).unwrap();
            assert!(statements_info_sql(&relation, MIN_STATEMENTS_INFO_VERSION - 1).is_none());
            let sql = statements_info_sql(&relation, MIN_STATEMENTS_INFO_VERSION).unwrap();
            assert!(sql.contains("stats_reset"));
            assert!(
                sql.ends_with(&format!(
                    r#" AS reset, dealloc::text AS dealloc FROM {expected}."pg_stat_statements_info""#
                )),
                "{sql}"
            );
        }
    }

    fn fixture_owner() -> Engine {
        static OWNER: std::sync::OnceLock<Engine> = std::sync::OnceLock::new();
        *OWNER.get_or_init(|| {
            culprit_model::Roster::new([&culprit_postgres_portable::PROFILE], &[&culprit_postgres_portable::ID])
                .expect("one native profile has one engine id")
                .require(&culprit_postgres_portable::ID)
                .expect("the native profile admits its own id")
        })
    }

    #[test]
    fn cloud_detection() {
        assert_eq!(detect_platform("", false, "example.tsdb.cloud.timescale.com"), Some(Platform::TigerData));
        assert_eq!(detect_platform("timescaledb", false, "localhost"), None);
        assert_eq!(detect_platform("rds", false, "x"), Some(Platform::AmazonRds));
        assert_eq!(detect_platform("", true, "x"), Some(Platform::AmazonAurora));
        assert_eq!(detect_platform("", false, "a.postgres.database.azure.com"), Some(Platform::AzureDatabase));
        assert_eq!(detect_platform("alloydb", false, "10.0.0.5"), Some(Platform::GoogleAlloyDb));
        assert_eq!(detect_platform("", false, "ep-cool-1.eu-central-1.aws.neon.tech"), Some(Platform::Neon));
        assert_eq!(detect_platform("", false, "localhost"), None);
    }

    fn probe(statements: StatementsAccess) -> Probe {
        Probe {
            owner: fixture_owner(),
            version_num: 160_000,
            version: "16.2 (Debian 16.2-1)".into(),
            timescale_version: None,
            timescale_schema: None,
            database: "shop".into(),
            size_bytes: None,
            started_at: None,
            now: "2026-11-08T10:00:00Z".into(),
            user: "Monitor".into(),
            privileged: true,
            platform: None,
            statements,
            preloaded: Some(false),
            can_create_extension: true,
            standby: false,
            elevated: false,
        }
    }

    fn missing(probe: &Probe, capability: Capability) -> (String, Option<String>) {
        let info = probe.server_info();
        let m = info.missing.iter().find(|m| m.capability == capability).unwrap();
        (m.reason.to_string(), m.present_fix(culprit_model::AdviceDisclosure::Granted, probe.owner.spec()).unwrap())
    }

    #[test]
    fn managed_statement_advice_keeps_the_service_and_extension_together() {
        let mut connection = probe(StatementsAccess::NotInstalled);
        for (platform, key) in [
            (Platform::AmazonRds, "model.platform.preload.parameter_group"),
            (Platform::AmazonAurora, "model.platform.preload.parameter_group"),
            (Platform::AzureDatabase, "model.platform.preload.azure_database"),
            (Platform::GoogleAlloyDb, "model.platform.preload.google_alloydb"),
            (Platform::TigerData, "model.platform.preload.tiger_data"),
        ] {
            connection.platform = Some(platform);
            assert_eq!(connection.statements_fix(), Message::catalog(key, &[("library", "pg_stat_statements".into())]));
        }
        for (platform, label) in
            [(Platform::GoogleCloudSql, "Google Cloud SQL"), (Platform::Neon, "Neon"), (Platform::Supabase, "Supabase")]
        {
            connection.platform = Some(platform);
            let advice = connection.statements_fix();
            assert_eq!(
                advice,
                culprit_model::message!(
                    "model.platform.preload.preloaded",
                    library = "pg_stat_statements",
                    platform = label
                )
            );
            assert!(advice.render().contains("CREATE EXTENSION"));
        }
    }

    #[test]
    fn a_shared_copy_keeps_the_statement_that_creates_the_extension() {
        let mut connection = probe(StatementsAccess::NotInstalled);
        for (preloaded, can_create_extension) in [(true, true), (true, false), (false, true)] {
            (connection.preloaded, connection.can_create_extension) = (Some(preloaded), can_create_extension);
            let fix = connection.statements_fix();
            assert!(fix.render().contains(CREATE_STATEMENTS_EXTENSION));
            assert_eq!(fix.shared(connection.owner.spec().grammar()).unwrap().render(), fix.render());
        }
    }

    #[test]
    fn the_extension_action_requires_confirmed_preload_and_an_absent_extension() {
        for language in culprit_model::i18n::languages() {
            culprit_model::i18n::scope(&language.code, || {
                for preloaded in [None, Some(false), Some(true)] {
                    for absent in [false, true] {
                        let state = if absent {
                            StatementsAccess::NotInstalled
                        } else {
                            StatementsAccess::NotLoaded("not loaded".into())
                        };
                        let mut probe = probe(state);
                        probe.preloaded = preloaded;
                        let server = probe.server_info();
                        let missing =
                            server.missing.iter().find(|m| m.capability == Capability::StatementStats).unwrap();
                        assert_eq!(missing.action.is_some(), preloaded == Some(true) && absent);
                        if let Some(action) = &missing.action {
                            assert_eq!(action.sql, AdviceSql::from_fragment(advice::CREATE_STATEMENTS_EXTENSION));
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn grant_fix_quotes_a_reserved_role() {
        let mut probe = probe(StatementsAccess::Failed("permission denied".into()));
        probe.user = "select".into();
        assert_eq!(
            missing(&probe, Capability::StatementStats).1.as_deref(),
            Some(r#"GRANT pg_read_all_stats TO "select";"#)
        );
    }

    // Why each capability is locked and how to unlock it, word for word.
    #[test]
    fn locked_capabilities_in_english() {
        let restart = "Add pg_stat_statements to shared_preload_libraries, restart, then run CREATE EXTENSION \
                       pg_stat_statements; in this database.";
        let not_installed = probe(StatementsAccess::NotInstalled);
        assert_eq!(
            missing(&not_installed, Capability::StatementStats),
            (
                "The pg_stat_statements extension is not installed in this database, so Culprit cannot see which \
                 queries use the most time."
                    .into(),
                Some(restart.into())
            )
        );
        assert_eq!(
            missing(&not_installed, Capability::QueryPlans),
            (
                "Plans for the heaviest queries come from pg_stat_statements, which is not available.".into(),
                Some(restart.into())
            )
        );
        let preloaded = "The server already loads it, so no restart is needed and the statistics it has been recording \
                         since the last restart appear right away.";
        let mut p = probe(StatementsAccess::NotInstalled);
        p.preloaded = Some(true);
        assert_eq!(
            missing(&p, Capability::StatementStats).1.unwrap(),
            format!("Run CREATE EXTENSION pg_stat_statements; in this database. {preloaded}")
        );
        p.can_create_extension = false;
        assert_eq!(
            missing(&p, Capability::StatementStats).1.unwrap(),
            format!(
                "Run CREATE EXTENSION pg_stat_statements; in this database as a user who can create extensions (an \
                 admin role, or the database owner). {preloaded}"
            )
        );
        p.preloaded = None;
        assert_eq!(
            missing(&p, Capability::StatementStats).1.unwrap(),
            "This login cannot read shared_preload_libraries. Ask an administrator to verify whether \
             pg_stat_statements is already loaded. If loaded, creating its extension in this database exposes its \
             statistics without a restart; otherwise configure the preload and restart first."
        );
        let not_loaded = probe(StatementsAccess::NotLoaded("it must be loaded via shared_preload_libraries".into()));
        assert_eq!(
            missing(&not_loaded, Capability::StatementStats).0,
            "pg_stat_statements is installed but not loaded by the server (it must be loaded via \
             shared_preload_libraries)."
        );
        let failed = probe(StatementsAccess::Failed("permission denied for view pg_stat_statements".into()));
        assert_eq!(
            missing(&failed, Capability::StatementStats),
            (
                "Reading pg_stat_statements failed: permission denied for view pg_stat_statements".into(),
                Some("GRANT pg_read_all_stats TO \"Monitor\";".into())
            )
        );
        let mut old = probe(StatementsAccess::Usable {
            relation: statements_relation("public", &culprit_postgres_portable::PROFILE).unwrap(),
            info: Ok(None),
            parallel_workers: false,
        });
        old.version_num = 110_022;
        old.version = "11.22".into();
        let upgrade = (
            "Planning the heaviest queries without running them needs PostgreSQL 12 or newer. This server runs 11.22."
                .to_string(),
            Some("Upgrade to PostgreSQL 12 or newer, or explain a query with sample values in the editor.".to_string()),
        );
        assert_eq!(missing(&old, Capability::GenericPlans), upgrade);
        assert_eq!(missing(&old, Capability::QueryPlans), upgrade);
        old.privileged = false;
        assert_eq!(
            missing(&old, Capability::WaitStats),
            (
                "Other sessions' state and waits are hidden from this login.".into(),
                Some("GRANT pg_monitor TO \"Monitor\";".into())
            )
        );
    }

    #[test]
    fn the_transport_census_excludes_the_whole_scan_and_keeps_unlabelled_tcp_clients() {
        for version in [MIN_UNENCRYPTED_SESSIONS_VERSION, 99_999, 100_000, 119_999, 120_000, 180_000] {
            let sql = unencrypted_sessions_sql(version);
            assert!(sql.contains("a.application_name IS DISTINCT FROM 'culprit'"));
            assert!(sql.contains("a.pid <> pg_catalog.pg_backend_pid()"));
            assert!(sql.contains("a.client_addr IS NOT NULL"));
            assert!(sql.contains("s.ssl IS FALSE"));
            assert_eq!(sql.contains("a.backend_type = 'client backend'"), version >= 100_000);
            assert_eq!(sql.contains("pg_stat_replication"), version < 100_000);
            assert_eq!(sql.contains("pg_stat_gssapi"), version >= 120_000);
        }
    }

    #[test]
    fn unencrypted_session_census_excludes_gssapi_encrypted_backends_from_pg12_onward() {
        let pg11 = unencrypted_sessions_sql(110_019);
        assert!(pg11.contains("pg_stat_ssl"));
        assert!(!pg11.contains("pg_stat_gssapi"));

        let pg16 = unencrypted_sessions_sql(160_004);
        assert!(pg16.contains("LEFT JOIN pg_catalog.pg_stat_gssapi AS g ON g.pid = a.pid"));
        assert!(pg16.contains("COALESCE(g.encrypted, FALSE) IS FALSE"));
    }

    #[test]
    fn quoted_relation_quotes_special_and_empty_identifiers() {
        let profile = &culprit_postgres_portable::PROFILE;
        assert_eq!(
            QuotedRelation::qualified(profile, "public", "pg_stat_statements").unwrap().as_str(),
            "\"public\".\"pg_stat_statements\""
        );
        assert_eq!(
            QuotedRelation::qualified(profile, "ops \"one\"", "gv$pg_settings").unwrap().as_str(),
            "\"ops \"\"one\"\"\".\"gv$pg_settings\""
        );
        assert_eq!(
            QuotedRelation::qualified(profile, "", "t").unwrap_err().code,
            culprit_model::ErrorCode::InvalidInput
        );
        assert_eq!(
            statements_access_sql(&statements_relation("my schema", profile).unwrap()),
            "SELECT 1 FROM \"my schema\".\"pg_stat_statements\" LIMIT 1"
        );
    }
}

#[cfg(test)]
mod access_tests {
    use super::*;
    use culprit_model::{
        ErrorCode,
        error::{DatabaseCode, DatabaseFailure},
    };

    fn native_failure(state: Option<&str>, words: &'static str) -> culprit_model::Error {
        culprit_model::Error::database(
            ErrorCode::QueryFailed,
            DatabaseFailure::Other,
            state.and_then(DatabaseCode::sql_state),
        )
        .with_message(words)
    }

    #[test]
    fn owned_statement_access_uses_the_original_native_sqlstate() {
        let failure = native_failure(Some("55000"), "native prerequisite");
        assert!(
            matches!(classify_statement_access_failure(failure), StatementsAccess::NotLoaded(message) if message == "native prerequisite")
        );
    }

    #[tokio::test]
    async fn an_unread_statement_reset_keeps_its_error() {
        use culprit_protocol::{CollectionStop, text_query::scripted::Reader};
        let mut reader =
            Reader { replies: [Ok(vec![]), Err(CollectionStop::TimedOut.error())].into(), ..Reader::default() };
        let access =
            statements_access(&mut reader, "public", 140_000, false, crate::reads::fixture_owner().spec()).await;
        let StatementsAccess::Usable { info: Err(error), .. } = access else { panic!("the statements can be read") };
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    }

    #[test]
    fn a_view_that_the_server_does_not_have_is_no_failed_read() {
        use culprit_model::error::{DatabaseCode, DatabaseFailure};
        let read = |state| {
            let code = DatabaseCode::sql_state(state);
            let error =
                culprit_model::Error::database(culprit_model::ErrorCode::QueryFailed, DatabaseFailure::Other, code);
            super::if_offered::<()>(Err(error))
        };
        assert!(["42P01", "42883", "0A000"].iter().all(|state| read(state).is_ok_and(|row| row.is_none())));
        assert!(["42501", "57014"].iter().all(|state| read(state).is_err()));
        assert!(super::if_offered::<()>(Err(culprit_model::Error::invalid("no state"))).is_err());
        assert_eq!(super::if_offered(Ok(Some(1))).unwrap(), Some(1));
    }

    #[test]
    fn unknown_or_different_native_state_cannot_be_promoted_by_error_message_text() {
        for sql_state in [None, Some("42501")] {
            let failure = native_failure(sql_state, "native 55000 prerequisite");
            assert!(
                matches!(classify_statement_access_failure(failure), StatementsAccess::Failed(message) if message == "native 55000 prerequisite")
            );
        }
    }

    #[test]
    fn rejects_non_postgres_build_banner_in_connection_guard() {
        let other = ensure_postgres("PostgreSQL 15.2-YB-2.20.1.0-b0 on x86_64-pc-linux-gnu").unwrap_err();
        assert_eq!(other.code, culprit_model::ErrorCode::InvalidInput);
        assert!(other.hint.as_deref().unwrap().contains("--engine yugabyte"));
        assert!(ensure_postgres("PostgreSQL 16.4 on aarch64-unknown-linux-gnu").is_ok());
    }
}
