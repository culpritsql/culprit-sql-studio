//! Server identity, flavor, capabilities and source availability queries and interpretation.

use culprit_model::i18n::{Message, MessageValue};
use culprit_model::{AdviceDisclosure, AdviceFragment, AdviceIdentifierQuote, AdviceSql, ErrorCode, ErrorDetail};
use culprit_model::{Capability, Error, MissingCapability, Platform, Profile, Result, ServerInfo, Source, t};
use culprit_mysql_portable::{PROFILE, advice_fragments as advice};

use crate::{
    catalog::{HeldTables, NO_TABLE},
    grants::Grants,
    names::{self, Names, Spelling},
    reads::{Flavor, NativeEvidenceRow, ScanRow, capture::recipes::rights},
};
use culprit_model::error::DeclaredRight;

/// Single-row server identity, clock, and logging configuration probe. Bind the requested database name.
pub fn probe_sql() -> String {
    format!(
        "SELECT {database}, VERSION() AS version, @@version_comment AS comment, @@basedir AS basedir,
                CURRENT_USER() AS user_name, @@performance_schema AS ps,
                DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ') AS now,
                @@log_output AS log_output, @@slow_query_log AS slow_log, @@GLOBAL.long_query_time AS long_query_time,
                @@read_only AS read_only
           FROM {}",
        names::database(),
        database = names::COLUMNS
    )
}

/// Bind the resolved database name. The size is unknown if a change holds one of the tables.
pub fn database_size_query(flavor: Flavor, version: &str, held: HeldTables) -> String {
    let held = held.of(flavor, version, "t");
    let [rows, data, indexes] = ["TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH"].map(|column| held.unless_held(column));
    let mut size = format!("SUM({data} + {indexes})");
    if HeldTables::exist_on(flavor, version) {
        size = format!("IF(SUM({rows} = {NO_TABLE} AND {data} = 0), NULL, {size})");
    }
    if held.are_left_out {
        size = format!("IF(COUNT(held.its_name) = 0, {size}, NULL)");
    }
    let held = held.join();
    format!("SELECT {size} AS size FROM information_schema.TABLES t {held} WHERE TABLE_SCHEMA=CAST(? AS BINARY)")
}

/// Bind server uptime in whole seconds (`u64`).
pub const STARTED_AT_SQL: &str =
    "SELECT DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL ? SECOND, '%Y-%m-%dT%H:%i:%sZ') AS started";

pub const USERSTAT_SQL: &str = "SELECT @@userstat AS userstat";
pub const INNODB_READ_ONLY_SQL: &str = "SELECT @@innodb_read_only AS v";
pub const AURORA_VERSION_SQL: &str = "SELECT AURORA_VERSION() AS v";

/// What the probe learned about the server, shared by every collector.
pub struct Probe {
    pub version: String,
    pub comment: String,
    pub database: String,
    /// How the server's lists have that name, see [`Names`].
    pub spelling: Spelling,
    pub size_bytes: Option<f64>,
    pub started_at: Option<String>,
    pub now: String,
    pub user: String,
    pub platform: Option<Platform>,
    pub performance_schema: bool,
    pub flavor: Flavor,
    /// Where the slow query log goes (`FILE`, `TABLE`, `FILE,TABLE`, `NONE`), whether it is on, and its threshold.
    pub log_output: String,
    pub slow_query_log: bool,
    pub long_query_time: Option<f64>,
    /// MariaDB's (and Percona's) per-table and per-index read counters; `None` where the server has no such setting.
    pub userstat: Option<bool>,
    /// `read_only` or `innodb_read_only` is on: how replicas (and Aurora's readers) are usually set up. An error where the
    /// second one couldn't be read.
    pub read_only: Result<bool>,
    /// What the probe couldn't read, and why. The scan records each as a gap.
    pub unread: Vec<(Source, Error)>,
    /// What the login has in this database, which says whether a list that came back is the whole list.
    pub grants: Grants,
}

enum TableLogging {
    Enabled,
    SetOutput(AdviceFragment),
}

impl TableLogging {
    fn from_destinations(value: &str) -> Option<Self> {
        let (mut file, mut table, mut none) = (false, false, false);
        for destination in value.to_ascii_uppercase().split(',') {
            match destination.trim() {
                "FILE" => file = true,
                "TABLE" => table = true,
                "NONE" => none = true,
                _ => return None,
            }
        }
        // NONE overrides the other destinations. Keep any selected file when enabling table logging.
        Some(if table && !none {
            Self::Enabled
        } else if file {
            Self::SetOutput(advice::UNLOCK_FILE_TABLE)
        } else {
            Self::SetOutput(advice::UNLOCK_TABLE)
        })
    }
}

/// Only the source that refused SELECT can authorize a matching grant.
pub(crate) enum GrantSource {
    PerformanceSchema,
    SlowLog,
}

impl GrantSource {
    pub(crate) fn needs(&self) -> &'static [DeclaredRight] {
        match self {
            Self::PerformanceSchema => rights::INSTRUMENTS,
            Self::SlowLog => rights::SLOW_LOG,
        }
    }
}

impl Probe {
    pub(crate) fn names(&self) -> Names<'_> {
        Names { database: &self.database, flavor: self.flavor, spelling: &self.spelling }
    }

    pub fn product(&self) -> String {
        culprit_mysql_portable::version::product_label(self.flavor.product(), &self.version)
    }

    pub(crate) fn read_grant(&self, source: GrantSource, error: &Error) -> Option<AdviceSql> {
        if error.code != ErrorCode::PermissionDenied || matches!(error.detail, Some(ErrorDetail::CollectionStopped(_)))
        {
            return None;
        }
        self.select_grant(source).ok()
    }

    fn select_grant(&self, source: GrantSource) -> Result<AdviceSql> {
        let grant = match source {
            GrantSource::PerformanceSchema => advice::GRANT_PERFORMANCE_SCHEMA,
            GrantSource::SlowLog => advice::GRANT_SLOW_LOG,
        };
        let (login, host) = match self.user.rsplit_once('@') {
            Some((login, host)) => (login, Some(host)),
            None => (self.user.as_str(), None),
        };
        let mut sql = AdviceSql::builder();
        sql.fragment(grant).identifier(login, AdviceIdentifierQuote::StringLiteral);
        if let Some(host) = host {
            sql.fragment(advice::ACCOUNT_HOST).identifier(host, AdviceIdentifierQuote::StringLiteral);
        }
        sql.fragment(advice::SEMICOLON);
        let statement = sql.build();
        // Validate every component before attaching this optional action to the scan.
        statement.render(AdviceDisclosure::Redacted, PROFILE.dialect(), PROFILE.grammar())?;
        Ok(statement)
    }

    /// The slow query log is written to `mysql.slow_log`, where Culprit can read it.
    pub fn slow_log_table(&self) -> bool {
        matches!(TableLogging::from_destinations(&self.log_output), Some(TableLogging::Enabled))
    }

    /// The one statement that starts recording statements without a restart: the slow query log, into the table, at
    /// 100 ms (and, on MariaDB, per-index counters). Requires known destinations and at least one change.
    fn unlock_statement(&self) -> Option<AdviceSql> {
        let output = match TableLogging::from_destinations(&self.log_output)? {
            TableLogging::SetOutput(assignment) => Some(assignment),
            TableLogging::Enabled => None,
        };
        let assignments = [
            (self.userstat == Some(false)).then_some(advice::UNLOCK_USERSTAT),
            (!self.slow_query_log).then_some(advice::UNLOCK_SLOW_LOG),
            output,
            self.long_query_time.is_none_or(|t| t > 1.0).then_some(advice::UNLOCK_LONG_QUERY),
        ]
        .into_iter()
        .flatten()
        .map(AdviceSql::from_fragment);
        let body = AdviceSql::join(assignments, advice::COMMA_SPACE)?;
        Some(
            AdviceSql::from_fragment(advice::UNLOCK_SET)
                .concat(body)
                .concat(AdviceSql::from_fragment(advice::SEMICOLON)),
        )
    }

    fn performance_schema_restart(&self) -> Message {
        culprit_model::message!("provider.mysql.probe.performance_schema_restart", server = self.flavor.name())
    }

    /// How to get statement statistics when performance_schema is off: the no-restart path first.
    fn statements_missing(&self, reason: Message) -> MissingCapability {
        let missing = MissingCapability::new(Capability::PerformanceSchema, reason);
        let Some(statement) = self.unlock_statement() else {
            return missing.with_fix(self.performance_schema_restart());
        };
        let Ok(sql) = statement.in_a_sentence(PROFILE.dialect(), PROFILE.grammar()) else {
            return missing.with_fix(self.performance_schema_restart());
        };
        let fix = Message::paragraph(vec![
            culprit_model::message!("provider.mysql.probe.slow_log_now", sql = sql, server = self.flavor.name()),
            self.performance_schema_restart(),
        ]);
        let detail = Message::paragraph(vec![
            culprit_model::message!("provider.mysql.probe.slow_log_detail", server = self.flavor.name()),
            self.performance_schema_restart(),
        ]);
        missing.with_fix(fix).with_action(statement, Some(detail))
    }

    pub fn server_info(&self, profile: &Profile) -> ServerInfo {
        let mut capabilities = vec![Capability::TableStats, Capability::Sessions, Capability::EstimatedPlans];
        let mut missing = Vec::new();
        if self.performance_schema {
            capabilities.extend([Capability::PerformanceSchema, Capability::IndexUsage, Capability::QueryPlans]);
        } else {
            // MariaDB ships with performance_schema off; MySQL with it on, so off there is someone's choice.
            let reason = match self.flavor {
                Flavor::Mariadb => culprit_model::message!("provider.mysql.probe.no_statements.mariadb"),
                Flavor::Mysql => culprit_model::message!("provider.mysql.probe.no_statements.mysql"),
            };
            missing.push(self.statements_missing(reason));
            if self.userstat == Some(true) {
                capabilities.push(Capability::IndexUsage);
            } else {
                // MariaDB also counts index reads with userstat, which needs no restart; MySQL has no such setting.
                let (reason, fix) = match self.flavor {
                    Flavor::Mariadb => (
                        culprit_model::message!("provider.mysql.probe.no_index_usage.mariadb"),
                        culprit_model::message!(
                            "provider.mysql.probe.no_index_usage.mariadb_fix",
                            sql = MessageValue::word("SET GLOBAL userstat = ON;")
                        ),
                    ),
                    Flavor::Mysql => (
                        culprit_model::message!("provider.mysql.probe.no_index_usage.mysql"),
                        culprit_model::message!("provider.mysql.probe.no_index_usage.mysql_fix"),
                    ),
                };
                missing.push(MissingCapability::new(Capability::IndexUsage, reason).with_fix(fix));
            }
            if self.slow_query_log && self.slow_log_table() {
                capabilities.push(Capability::QueryPlans);
            } else {
                missing.push(MissingCapability::new(
                    Capability::QueryPlans,
                    culprit_model::message!("provider.mysql.probe.no_recorded_statements"),
                ));
            }
        }
        // Logged statements are a workload of their own without performance_schema, and samples to plan with it.
        if self.slow_query_log && self.slow_log_table() {
            capabilities.push(Capability::SlowLog);
        }
        ServerInfo {
            engine: crate::ID,
            product: self.product(),
            version: self.version.clone(),
            edition: Some(self.comment.clone()).filter(|c| !c.is_empty()),
            cloud: self.platform.map(|p| p.label_in(profile).to_string()),
            platform: self.platform,
            database: self.database.clone(),
            database_size_bytes: self.size_bytes,
            started_at: self.started_at.clone(),
            read_only_session: true,
            capabilities,
            missing,
        }
    }
}

pub fn needs_database_error() -> Error {
    Error::invalid(t!("provider.mysql.probe.needs_database")).with_hint(t!("provider.mysql.probe.needs_database_hint"))
}

pub fn no_server_information_error() -> Error {
    Error::internal(t!("provider.mysql.probe.no_server_information"))
}

pub fn resolved_database(row: &impl NativeEvidenceRow, requested: &str) -> Result<String> {
    row.native_text("database_name")?
        .ok_or_else(|| Error::not_found(t!("provider.mysql.probe.no_such_database", database = requested)))
}

/// Platform classification from endpoint hostname alone, before probing Aurora.
pub fn platform_from_host(host: &str) -> Option<Platform> {
    let host = host.to_ascii_lowercase();
    if host.ends_with(".mysql.database.azure.com") || host.ends_with(".mariadb.database.azure.com") {
        return Some(Platform::AzureDatabase);
    }
    if host.contains(".skysql.") || host.ends_with(".mariadb.com") {
        return Some(Platform::MariaDbCloud);
    }
    None
}

/// Platform classification after an optional Aurora version probe on MySQL. `is_aurora` is `None` where that probe
/// failed: a server at Amazon is then Aurora or RDS, and nothing says which.
pub fn detect_platform(host: &str, basedir: &str, comment: &str, is_aurora: Option<bool>) -> Option<Platform> {
    if let Some(platform) = platform_from_host(host) {
        return Some(platform);
    }
    if is_aurora == Some(true) {
        return Some(Platform::AmazonAurora);
    }
    let host = host.to_ascii_lowercase();
    if host.contains(".rds.amazonaws.com") || basedir.contains("/rdsdbbin/") {
        return is_aurora.map(|_| Platform::AmazonRds);
    }
    if comment.to_ascii_lowercase().contains("google") || basedir.contains("/cloudsql") {
        return Some(Platform::GoogleCloudSql);
    }
    None
}

/// The caller adds what it couldn't read.
pub fn decode_probe(
    row: &impl ScanRow,
    database: String,
    size_bytes: Option<f64>,
    started_at: Option<String>,
    platform: Option<Platform>,
    userstat: Option<bool>,
    innodb_read_only: Result<bool>,
) -> Probe {
    let version = row.string("version");
    let comment = row.string("comment");
    let flavor = Flavor::of_version(&version);
    Probe {
        flavor,
        log_output: row.string("log_output"),
        slow_query_log: row.flag("slow_log"),
        long_query_time: row.number("long_query_time"),
        userstat,
        version,
        comment,
        spelling: Spelling::of(row, &database, flavor),
        database,
        size_bytes,
        started_at,
        now: row.string("now"),
        user: row.string("user_name"),
        platform,
        performance_schema: row.flag("ps"),
        read_only: if crate::instance::refuses_writes(row, "read_only").unwrap_or(false) {
            Ok(true)
        } else {
            innodb_read_only
        },
        unread: Vec::new(),
        grants: Grants::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unlock_sql(probe: &Probe) -> Option<String> {
        probe
            .unlock_statement()
            .map(|sql| sql.render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap())
    }

    fn fixture(flavor: Flavor, performance_schema: bool) -> Probe {
        Probe {
            version: "10.11.6-MariaDB".into(),
            comment: String::new(),
            database: "shop".into(),
            spelling: Spelling::Stored,
            size_bytes: None,
            started_at: None,
            now: "2026-10-11T12:00:00Z".into(),
            user: "app@%".into(),
            platform: None,
            performance_schema,
            flavor,
            log_output: "FILE".into(),
            slow_query_log: false,
            long_query_time: Some(10.0),
            userstat: (flavor == Flavor::Mariadb).then_some(false),
            read_only: Ok(false),
            unread: Vec::new(),
            grants: Grants::default(),
        }
    }

    #[test]
    fn live_and_retained_product_labels_agree_without_rewriting_the_native_version() {
        for (raw, release, label) in [
            ("5.5.5-11.8.3-MariaDB", "11.8.3-MariaDB", "MariaDB 11.8.3"),
            ("10.11.6-MariaDB-log", "10.11.6-MariaDB-log", "MariaDB 10.11.6"),
            ("8.0.36-commercial", "8.0.36-commercial", "MySQL 8.0.36"),
            ("8.4.11", "8.4.11", "MySQL 8.4.11"),
        ] {
            let flavor = Flavor::of_version(raw);
            let mut probe = fixture(flavor, true);
            probe.version = raw.into();
            let live = probe.server_info(&PROFILE);
            assert_eq!(live.version, raw);
            assert_eq!(live.product, label);
            let (id, retained) = crate::settings::product_version(flavor, raw).unwrap();
            assert_eq!(retained, release);
            assert_eq!(id, flavor.product().id);
            assert_eq!(culprit_mysql_portable::version::product_label(flavor.product(), &retained), live.product);
        }
    }

    #[test]
    fn unlock_advice_requires_recognized_log_destinations() {
        let mut p = fixture(Flavor::Mysql, false);
        for invalid in ["file's", "TABLE,file's", "", "FILE,"] {
            p.log_output = invalid.into();
            let missing = p
                .server_info(&culprit_mysql_portable::PROFILE)
                .missing
                .into_iter()
                .find(|m| m.capability == Capability::PerformanceSchema)
                .unwrap();
            assert!(missing.action.is_none(), "{invalid}");
            assert_eq!(missing.fix.unwrap().text(), p.performance_schema_restart().render());
            assert!(!p.slow_log_table());
        }
        for (current, assignment) in [("none", "'TABLE'"), ("FILE,NONE", "'FILE,TABLE'"), ("TABLE,NONE", "'TABLE'")] {
            p.log_output = current.into();
            assert!(!p.slow_log_table());
            assert!(unlock_sql(&p).unwrap().contains(&format!("GLOBAL log_output = {assignment}")));
        }
    }

    #[test]
    fn without_performance_schema_the_no_restart_path_comes_first() {
        let p = fixture(Flavor::Mariadb, false);
        assert_eq!(
            unlock_sql(&p).as_deref(),
            Some(
                "SET GLOBAL userstat = ON, GLOBAL slow_query_log = ON, GLOBAL log_output = 'FILE,TABLE', GLOBAL long_query_time = 0.1;"
            )
        );
        let info = p.server_info(&culprit_mysql_portable::PROFILE);
        assert_eq!(info.product, "MariaDB 10.11.6");
        let ps = info.missing.iter().find(|m| m.capability == Capability::PerformanceSchema).unwrap();
        let fix = ps.fix.as_ref().map(culprit_model::LocalizedText::text).unwrap();
        assert!(fix.starts_with("Run SET GLOBAL userstat = ON"), "{fix}");
        assert!(fix.contains("no restart needed") && fix.ends_with("restart MariaDB."), "{fix}");
        // Once the log goes to the table, only the restart remains.
        let logging = Probe {
            slow_query_log: true,
            log_output: "FILE,TABLE".into(),
            long_query_time: Some(0.1),
            userstat: Some(true),
            ..p
        };
        assert_eq!(logging.unlock_statement(), None);
        let info = logging.server_info(&culprit_mysql_portable::PROFILE);
        assert!(info.has(Capability::SlowLog) && info.has(Capability::QueryPlans) && info.has(Capability::IndexUsage));
        let mysql = fixture(Flavor::Mysql, false);
        assert!(!unlock_sql(&mysql).unwrap().contains("userstat"), "MySQL has no userstat");
    }

    /// Why each capability is missing, and its fix, as a person reads them.
    fn missing(p: &Probe) -> Vec<(Capability, String, Option<String>)> {
        p.server_info(&culprit_mysql_portable::PROFILE)
            .missing
            .into_iter()
            .map(|m| (m.capability, m.reason.to_string(), m.fix.as_ref().map(ToString::to_string)))
            .collect()
    }

    /// Its statements are ours, with nothing of an application or a server in them.
    #[test]
    fn a_shared_copy_says_the_same_about_a_locked_capability() {
        for flavor in [Flavor::Mariadb, Flavor::Mysql] {
            let missing = fixture(flavor, false).server_info(&PROFILE).missing;
            for mut fix in missing.into_iter().filter_map(|m| m.fix) {
                let said = fix.to_string();
                assert!(fix.share(PROFILE.grammar()));
                assert_eq!(fix.to_string(), said);
            }
        }
    }

    // Why a capability is locked and how to unlock it, word for word: its messages come from locales/en.json.
    #[test]
    fn locked_capabilities_say_why_in_english() {
        assert_eq!(
            missing(&fixture(Flavor::Mariadb, false)),
            [
                (
                    Capability::PerformanceSchema,
                    "performance_schema is off (MariaDB's default), so the server keeps no statement statistics.".into(),
                    Some(
                        "Run SET GLOBAL userstat = ON, GLOBAL slow_query_log = ON, GLOBAL log_output = 'FILE,TABLE', \
                         GLOBAL long_query_time = 0.1; MariaDB then logs statements slower than long_query_time to \
                         mysql.slow_log, which Culprit reads: no restart needed. Connections opened earlier keep the old \
                         threshold until they reconnect, and the settings last until the next restart unless they are \
                         also added to the server configuration. For statistics on every statement (not only slow \
                         ones) and waits, set performance_schema = ON in the server configuration and restart MariaDB."
                            .into()
                    )
                ),
                (
                    Capability::IndexUsage,
                    "MariaDB counts index reads only with performance_schema or userstat on.".into(),
                    Some(
                        "Run SET GLOBAL userstat = ON; to start counting (no restart needed), then scan again once the \
                         application has run for a while."
                            .into()
                    )
                ),
                (
                    Capability::QueryPlans,
                    "Plans come from the statements the server recorded, and it records none.".into(),
                    None
                ),
            ]
        );
        assert_eq!(
            missing(&fixture(Flavor::Mysql, false)),
            [
                (
                    Capability::PerformanceSchema,
                    "performance_schema is off, so MySQL keeps no statement statistics.".into(),
                    Some(
                        "Run SET GLOBAL slow_query_log = ON, GLOBAL log_output = 'FILE,TABLE', GLOBAL long_query_time \
                         = 0.1; MySQL then logs statements slower than long_query_time to mysql.slow_log, which Culprit \
                         reads: no restart needed. Connections opened earlier keep the old threshold until they \
                         reconnect, and the settings last until the next restart unless they are also added to the \
                         server configuration. For statistics on every statement (not only slow ones) and waits, set \
                         performance_schema = ON in the server configuration and restart MySQL."
                            .into()
                    )
                ),
                (
                    Capability::IndexUsage,
                    "performance_schema is off, so MySQL counts no index use.".into(),
                    Some("Set performance_schema = ON in the server configuration and restart MySQL.".into())
                ),
                (
                    Capability::QueryPlans,
                    "Plans come from the statements the server recorded, and it records none.".into(),
                    None
                ),
            ]
        );
        // With the slow query log already in the table, only the restart is left to say.
        let logging = Probe {
            slow_query_log: true,
            log_output: "TABLE".into(),
            long_query_time: Some(0.5),
            ..fixture(Flavor::Mysql, false)
        };
        assert_eq!(
            missing(&logging)[0].2.as_deref(),
            Some(
                "For statistics on every statement (not only slow ones) and waits, set performance_schema = ON in the \
                 server configuration and restart MySQL."
            )
        );
        assert!(missing(&fixture(Flavor::Mysql, true)).is_empty());
    }

    #[test]
    fn started_at_sql_binds_uptime_seconds() {
        assert!(STARTED_AT_SQL.contains("INTERVAL ? SECOND"));
    }

    #[test]
    fn grant_target_escapes_backslashes_and_quotes_in_user_and_host() {
        let mut probe = fixture(Flavor::Mysql, true);
        for (account, expected) in [
            (r"app\@host\", r"'app\\'@'host\\'"),
            (r"o'brien\@10.0.0.1\", r"'o''brien\\'@'10.0.0.1\\'"),
            (r"service\", r"'service\\'"),
            ("data@team@host's", "'data@team'@'host''s'"),
        ] {
            probe.user = account.into();
            let sql = probe.select_grant(GrantSource::PerformanceSchema).unwrap();
            let render = |disclosure| sql.render(disclosure, PROFILE.dialect(), PROFILE.grammar()).unwrap();
            for level in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
                assert_eq!(render(level), format!("GRANT SELECT ON performance_schema.* TO {expected};"));
            }
        }
    }

    #[test]
    fn a_shared_grant_names_the_login_and_the_host() {
        let mut probe = fixture(Flavor::Mariadb, false);
        probe.user = "reader@app-1".into();
        let sql = probe.select_grant(GrantSource::SlowLog).unwrap();
        let scrubbed = sql.redact(AdviceDisclosure::Redacted, PROFILE.dialect(), PROFILE.grammar()).unwrap();
        assert_eq!(
            scrubbed.render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap(),
            "GRANT SELECT ON mysql.slow_log TO 'reader'@'app-1';"
        );
    }

    #[test]
    fn invalid_accounts_cannot_authorize_a_partial_grant() {
        let mut probe = fixture(Flavor::Mysql, true);
        let denied = Error::new(ErrorCode::PermissionDenied, "denied");
        for bad in ["app\0@host", "app@host\x1a", "service\0", "service\x1a", "", "@host", "app@", "app\n@host"] {
            probe.user = bad.into();
            assert_eq!(
                probe.select_grant(GrantSource::PerformanceSchema).unwrap_err().code,
                ErrorCode::InvalidInput,
                "{bad:?}"
            );
            assert!(probe.read_grant(GrantSource::SlowLog, &denied).is_none());
        }
    }
}
