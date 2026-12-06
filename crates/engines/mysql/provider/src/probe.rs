//! Server identity, flavor, capabilities and source availability before collection.
use crate::{
    connect::{Connector, Flavor},
    rows::{query_one, query_with},
    vars,
};
use culprit_model::i18n::Message;
use culprit_model::{Capability, Error, MissingCapability, Platform, Result, ServerInfo, t};
use mysql_async::Value;

/// What the probe learned about the server, shared by every collector.
pub struct Probe {
    pub version: String,
    pub comment: String,
    pub database: String,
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
    /// `read_only` or `innodb_read_only` is on: how replicas (and Aurora's readers) are usually set up.
    pub read_only: bool,
}

enum TableLogging {
    Enabled,
    SetOutput(&'static str),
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
            Self::SetOutput("FILE,TABLE")
        } else {
            Self::SetOutput("TABLE")
        })
    }
}

impl Probe {
    pub fn product(&self) -> String {
        let short = self.version.split('-').next().unwrap_or(&self.version);
        format!("{} {short}", self.flavor.name())
    }

    pub(crate) fn grant_target(&self) -> String {
        match self.user.split_once('@') {
            Some((user, host)) => format!("'{}'@'{}'", user.replace('\'', "''"), host.replace('\'', "''")),
            None => format!("'{}'", self.user.replace('\'', "''")),
        }
    }

    /// The slow query log is written to `mysql.slow_log`, where Culprit can read it.
    pub fn slow_log_table(&self) -> bool {
        matches!(TableLogging::from_destinations(&self.log_output), Some(TableLogging::Enabled))
    }

    /// The one statement that starts recording statements without a restart: the slow query log, into the table, at
    /// 100 ms (and, on MariaDB, per-index counters). Requires known destinations and at least one change.
    fn unlock_statement(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        if self.userstat == Some(false) {
            parts.push("GLOBAL userstat = ON".into());
        }
        if !self.slow_query_log {
            parts.push("GLOBAL slow_query_log = ON".into());
        }
        if let TableLogging::SetOutput(output) = TableLogging::from_destinations(&self.log_output)? {
            parts.push(format!("GLOBAL log_output = '{output}'"));
        }
        if self.long_query_time.is_none_or(|t| t > 1.0) {
            parts.push("GLOBAL long_query_time = 0.1".into());
        }
        (!parts.is_empty()).then(|| format!("SET {};", parts.join(", ")))
    }

    fn performance_schema_restart(&self) -> Message {
        culprit_model::message!("provider.mysql.probe.performance_schema_restart", server = self.flavor.name())
    }

    /// How to get statement statistics when performance_schema is off: the no-restart path first.
    fn statements_fix(&self) -> Message {
        match self.unlock_statement() {
            Some(sql) => Message::paragraph(vec![
                culprit_model::message!("provider.mysql.probe.slow_log_now", sql = sql, server = self.flavor.name()),
                self.performance_schema_restart(),
            ]),
            None => self.performance_schema_restart(),
        }
    }

    fn statements_missing(&self, reason: Message) -> MissingCapability {
        let missing = MissingCapability::new(Capability::PerformanceSchema, reason).with_fix(self.statements_fix());
        match self.unlock_statement() {
            Some(sql) => missing.with_action(
                sql,
                Some(Message::paragraph(vec![
                    culprit_model::message!("provider.mysql.probe.slow_log_detail", server = self.flavor.name()),
                    self.performance_schema_restart(),
                ])),
            ),
            None => missing,
        }
    }

    pub fn server_info(&self, profile: &culprit_model::Profile) -> ServerInfo {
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
                            sql = "SET GLOBAL userstat = ON;"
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
            engine: culprit_mysql_knowledge::ID,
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

pub(crate) fn database_of(connector: &Connector) -> Result<String> {
    connector.database.clone().ok_or_else(|| {
        Error::invalid(t!("provider.mysql.probe.needs_database"))
            .with_hint(t!("provider.mysql.probe.needs_database_hint"))
    })
}

pub(crate) fn resolved_database(row: &crate::rows::Rec, requested: &str) -> Result<String> {
    row.native_text("database_name")?
        .ok_or_else(|| Error::not_found(t!("provider.mysql.probe.no_such_database", database = requested)))
}

pub async fn probe(conn: &mut impl crate::read::QueryRead, connector: &Connector) -> Result<Probe> {
    let requested = database_of(connector)?;
    let row = conn
        .read(
            &format!(
            "SELECT ({}) AS database_name, VERSION() AS version, @@version_comment AS comment, @@basedir AS basedir,
                    CURRENT_USER() AS user_name, @@performance_schema AS ps,
                    DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%dT%H:%i:%sZ') AS now,
                    @@log_output AS log_output, @@slow_query_log AS slow_log, @@long_query_time AS long_query_time,
                    @@read_only AS read_only",
            culprit_mysql_knowledge::catalog::RESOLVE_SCHEMA
        ),
            vec![Value::from(requested.as_str())],
            1,
        )
        .await?
        .pop()
        .ok_or_else(|| Error::internal(t!("provider.mysql.probe.no_server_information")))?;
    let database = resolved_database(&row, &requested)?;
    let size = query_with(
        conn,
        "SELECT SUM(DATA_LENGTH + INDEX_LENGTH) AS size FROM information_schema.TABLES WHERE TABLE_SCHEMA=CAST(? AS BINARY)",
        vec![Value::from(database.as_str())],
    )
    .await?
    .into_iter()
    .next();
    let uptime = vars::status(conn, &["Uptime"]).await.ok().and_then(|s| s.get("Uptime").copied());
    let started_at = match uptime {
        Some(seconds) => query_one(
            conn,
            &format!(
                "SELECT DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL {} SECOND, '%Y-%m-%dT%H:%i:%sZ') AS started",
                seconds as u64
            ),
        )
        .await?
        .map(|r| r.string("started")),
        None => None,
    };
    let version = row.string("version");
    let comment = row.string("comment");
    let flavor = Flavor::of_version(&version);
    let platform = detect_platform(conn, &connector.host, &row.string("basedir"), &comment, flavor).await;
    let userstat = match flavor {
        Flavor::Mariadb => {
            query_one(conn, "SELECT @@userstat AS userstat").await.ok().flatten().map(|r| r.flag("userstat"))
        }
        Flavor::Mysql => None,
    };
    Ok(Probe {
        flavor,
        log_output: row.string("log_output"),
        slow_query_log: row.flag("slow_log"),
        long_query_time: row.number("long_query_time"),
        userstat,
        version,
        comment,
        database,
        size_bytes: size.and_then(|r| r.number("size")),
        started_at,
        now: row.string("now"),
        user: row.string("user_name"),
        platform,
        performance_schema: row.flag("ps"),
        // innodb_read_only (Aurora's readers) is read on its own: a server without it must not fail the probe.
        read_only: row.flag("read_only")
            || query_one(conn, "SELECT @@innodb_read_only AS v").await.ok().flatten().is_some_and(|r| r.flag("v")),
    })
}

async fn detect_platform(
    conn: &mut impl crate::read::QueryRead,
    host: &str,
    basedir: &str,
    comment: &str,
    flavor: Flavor,
) -> Option<Platform> {
    let host = host.to_ascii_lowercase();
    if host.ends_with(".mysql.database.azure.com") {
        return Some(Platform::AzureDatabase);
    }
    if host.ends_with(".mariadb.database.azure.com") {
        return Some(Platform::AzureDatabase);
    }
    if host.contains(".skysql.") || host.ends_with(".mariadb.com") {
        return Some(Platform::MariaDbCloud);
    }
    let aurora =
        flavor == Flavor::Mysql && query_one(conn, "SELECT AURORA_VERSION() AS v").await.ok().flatten().is_some();
    if aurora {
        return Some(Platform::AmazonAurora);
    }
    if host.contains(".rds.amazonaws.com") || basedir.contains("/rdsdbbin/") {
        return Some(Platform::AmazonRds);
    }
    if comment.to_ascii_lowercase().contains("google") || basedir.contains("/cloudsql") {
        return Some(Platform::GoogleCloudSql);
    }
    None
}

#[cfg(test)]
pub(crate) fn fixture(flavor: Flavor, performance_schema: bool) -> Probe {
    Probe {
        version: "10.11.6-MariaDB".into(),
        comment: String::new(),
        database: "shop".into(),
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
        read_only: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::fixture as probe;

    #[test]
    fn unlock_advice_requires_recognized_log_destinations() {
        let mut p = probe(Flavor::Mysql, false);
        for invalid in ["file's", "TABLE,file's", "", "FILE,"] {
            p.log_output = invalid.into();
            let missing = p
                .server_info(crate::fixture_owner().spec())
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
            assert!(p.unlock_statement().unwrap().contains(&format!("GLOBAL log_output = {assignment}")));
        }
    }

    #[test]
    fn without_performance_schema_the_no_restart_path_comes_first() {
        let p = probe(Flavor::Mariadb, false);
        assert_eq!(
            p.unlock_statement().as_deref(),
            Some(
                "SET GLOBAL userstat = ON, GLOBAL slow_query_log = ON, GLOBAL log_output = 'FILE,TABLE', GLOBAL long_query_time = 0.1;"
            )
        );
        let info = p.server_info(crate::fixture_owner().spec());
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
        let info = logging.server_info(crate::fixture_owner().spec());
        assert!(info.has(Capability::SlowLog) && info.has(Capability::QueryPlans) && info.has(Capability::IndexUsage));
        let mysql = probe(Flavor::Mysql, false);
        assert!(!mysql.unlock_statement().unwrap().contains("userstat"), "MySQL has no userstat");
    }

    /// Why each capability is missing, and its fix, as a person reads them.
    fn missing(p: &Probe) -> Vec<(Capability, String, Option<String>)> {
        p.server_info(crate::fixture_owner().spec())
            .missing
            .into_iter()
            .map(|m| (m.capability, m.reason.to_string(), m.fix.as_ref().map(ToString::to_string)))
            .collect()
    }

    // Why a capability is locked and how to unlock it, word for word: its messages come from locales/en.json.
    #[test]
    fn locked_capabilities_say_why_in_english() {
        assert_eq!(
            missing(&probe(Flavor::Mariadb, false)),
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
            missing(&probe(Flavor::Mysql, false)),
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
            ..probe(Flavor::Mysql, false)
        };
        assert_eq!(
            missing(&logging)[0].2.as_deref(),
            Some(
                "For statistics on every statement (not only slow ones) and waits, set performance_schema = ON in the \
                 server configuration and restart MySQL."
            )
        );
        assert!(missing(&probe(Flavor::Mysql, true)).is_empty());

        let connector = Connector::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "db.example.com".into(),
            user: Some("reader".into()),
            ..Default::default()
        })
        .unwrap();
        let e = database_of(&connector).unwrap_err();
        assert_eq!(
            (e.message.as_str(), e.hint.as_deref()),
            (
                "A MySQL or MariaDB connection needs a database (schema) to analyze",
                Some("Add it to the connection string, e.g. mysql://user@host:3306/shop")
            )
        );
    }
}
