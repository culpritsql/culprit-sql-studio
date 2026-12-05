//! MySQL and MariaDB checks over qualified catalog and measured evidence. Selection of plan and
//! workload ownership happens at admission. Wording reads the selected case, not a Core snapshot.

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Finding, Scan, Tense, Verdict, Wording,
    Words,
    evidence::{RateBasis, Requirement},
};

use culprit_model::{
    CheckId, FindingId, Fix, HistogramStrategy, Metric, Result, ServerInfo, SettingChange, Severity, Unit,
    catalog::{IndexStat, TableStat},
    catalog_key,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Impact, QueryRef, Subject, SubjectKind},
    format,
    i18n::Message,
    t,
};

use crate::operations::{GaleraRow, SettingRow};

pub const CHECKS: &[&str] = &["config", "cluster-health", "missing-histogram", "row-lock-waits"];
const MINUTE_MS: f64 = 60_000.0;

fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

fn base_score(severity: Severity) -> f64 {
    match severity {
        Severity::Low => 8.0,
        Severity::Medium => 22.0,
        Severity::High => 45.0,
    }
}

fn finding(check: &str, key: &str, category: Category, subject: Subject) -> Result<Finding> {
    let check = CheckId::parse(check)?;
    Ok(Finding {
        id: FindingId::new(&check, key)?,
        check,
        category,
        subject,
        severity: Severity::Low,
        confidence: Confidence::Medium,
        actionability: Actionability::default(),
        impact: Impact::default(),
        title: String::new(),
        summary: String::new(),
        fix: None,
        metrics: Vec::new(),
        queries: Vec::new(),
        verify: Vec::new(),
        verification_basis: Default::default(),
        caveats: Vec::new(),
        last_seen: None,
        inactive: false,
        facts: Default::default(),
    })
}

fn setting_finding(key: &str, severity: Severity, title: String, summary: String, fix: Fix) -> Result<Finding> {
    let mut f = finding("config", key, Category::Configuration, subject(SubjectKind::Setting, key))?;
    f.severity = severity;
    f.impact.score = base_score(severity) * 0.8;
    f.impact.set_label(t!("common.impact.setting"));
    f.confidence = Confidence::Medium;
    f.title = title;
    f.summary = summary;
    f.fix = Some(fix);
    f.verify = vec![t!("check.config.verify.in_effect")];
    Ok(f)
}
fn after_restart(f: &mut Finding) {
    f.verify = vec![t!("check.config.verify.after_restart")];
}

pub type SettingsChange<'s> = dyn Fn(&[(&str, &str)]) -> SettingChange + 's;

pub struct ConfigWording<'s> {
    pub server: &'s ServerInfo,
    pub settings: &'s [SettingRow],
    pub since: &'s Message,
    /// The host supplies the common managed-setting wording (or the Stage 5 wording adapter).
    pub change_settings: &'s SettingsChange<'s>,
}
impl ConfigWording<'_> {
    fn engine_name(&self) -> &'static str {
        let profile = &culprit_mysql_portable::PROFILE;
        profile.product(&self.server.product).map_or_else(|| profile.label(), |product| product.label)
    }
}

pub struct ConfigInput<'s> {
    pub settings: &'s [SettingRow],
    pub tables: &'s [TableStat],
    pub indexes: &'s [IndexStat],
    pub counter_hours: Option<f64>,
    pub buffer_pool_hit: Option<f64>,
    pub buffer_pool_reads: Option<f64>,
    pub buffer_pool_wait_free: Option<f64>,
    pub workload_time_ms: Option<f64>,
    pub from_slow_log: bool,
    pub truncated_digests: usize,
}

fn value<'s>(settings: &'s [SettingRow], names: &[&str]) -> Option<&'s str> {
    names.iter().find_map(|name| {
        settings.iter().find(|row| row.name.eq_ignore_ascii_case(name)).and_then(|row| row.value.as_deref())
    })
}
fn number(settings: &[SettingRow], name: &str) -> Option<f64> {
    value(settings, &[name])?.trim().parse::<f64>().ok().filter(|value| value.is_finite())
}
fn is_on(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}
fn counter_hours(hours: Option<f64>) -> Option<f64> {
    hours.filter(|hours| hours.is_finite() && *hours >= culprit_model::workload::RATE_MIN_HOURS)
}

/// What MySQL's and MariaDB's settings establish, one finding each.
pub enum ConfigCase<'s> {
    /// The buffer pool, smaller than half the InnoDB data, serving under 99% of reads from memory.
    BufferPool {
        pool: f64,
        data: f64,
        hit: f64,
        reads: Option<f64>,
    },
    /// The slow query log is off: whether long_query_time is already a second or less, and log_output with TABLE in
    /// it where it lacks it.
    SlowQueryLog {
        lower_already: bool,
        output: Option<String>,
    },
    /// performance_schema is off; `logged`: Culprit reads the slow query log instead.
    PerformanceSchemaOff {
        logged: bool,
    },
    StatementsDigest,
    /// The digest table is full: its size as set, the digests lost, the share of statement time in the anonymous row,
    /// and the size to set.
    DigestsLost {
        size: &'s str,
        lost: f64,
        untracked_share: f64,
        room: String,
    },
    /// Statements cut off at max_digest_length.
    DigestLength {
        truncated: usize,
    },
    /// Queries waited for a clean buffer-pool page this many times.
    BufferPoolWaitFree {
        waits: f64,
        severity: Severity,
    },
}

pub fn config_verdict(case: &ConfigCase<'_>) -> Severity {
    match case {
        ConfigCase::PerformanceSchemaOff { logged: false } => Severity::High,
        ConfigCase::PerformanceSchemaOff { logged: true } | ConfigCase::StatementsDigest => Severity::Medium,
        ConfigCase::DigestsLost { untracked_share, .. } if *untracked_share >= 0.2 => Severity::Medium,
        ConfigCase::BufferPoolWaitFree { severity, .. } => *severity,
        _ => Severity::Low,
    }
}

pub fn decide_config<'s>(input: &ConfigInput<'s>) -> Vec<ConfigCase<'s>> {
    let mut out = Vec::new();
    let settings = input.settings;
    let hours = counter_hours(input.counter_hours);
    if let Some((pool, hit)) =
        number(settings, "innodb_buffer_pool_size").filter(|pool| *pool > 0.0).zip(input.buffer_pool_hit)
        && hours.is_some()
        && hit < 99.0
    {
        let data = input
            .tables
            .iter()
            .filter(|table| {
                !table.has_primary_key
                    || input.indexes.iter().any(|index| {
                        index.schema.eq_ignore_ascii_case(&table.schema)
                            && index.table.eq_ignore_ascii_case(&table.name)
                            && index.is_primary_key
                            && index.is_clustered
                    })
            })
            .filter_map(|table| table.total_bytes)
            .sum::<f64>();
        if data >= 1024.0 * 1024.0 * 1024.0 && pool < data * 0.5 {
            out.push(ConfigCase::BufferPool { pool, data, hit, reads: input.buffer_pool_reads });
        }
    }
    let ps_off = value(settings, &["performance_schema"]).is_some_and(|v| !is_on(v));
    if value(settings, &["slow_query_log"]).is_some_and(|v| !is_on(v)) && !ps_off {
        let output = value(settings, &["log_output"]).unwrap_or("FILE").trim().to_ascii_uppercase();
        let output = (!output.split(',').any(|channel| channel.trim() == "TABLE")).then(|| {
            if output.is_empty() || output == "NONE" { "TABLE".to_owned() } else { format!("{output},TABLE") }
        });
        let lower_already = number(settings, "long_query_time").is_some_and(|seconds| seconds <= 1.0);
        out.push(ConfigCase::SlowQueryLog { lower_already, output });
    }
    if ps_off {
        out.push(ConfigCase::PerformanceSchemaOff { logged: input.from_slow_log });
        return out;
    }
    if value(settings, &["performance_schema.consumer.statements_digest"]).is_some_and(|v| v.eq_ignore_ascii_case("NO"))
    {
        out.push(ConfigCase::StatementsDigest);
    }
    let lost = number(settings, "performance_schema_digest_lost").unwrap_or(0.0);
    let untracked = number(settings, "performance_schema.untracked_ms").unwrap_or(0.0);
    let total = input.workload_time_ms.unwrap_or(0.0);
    if lost > 0.0 || (total > 0.0 && untracked / (total + untracked) >= 0.05) {
        let size = value(settings, &["performance_schema_digests_size"]).unwrap_or("10000");
        let share = if total + untracked > 0.0 { untracked / (total + untracked) } else { 0.0 };
        let room = size.trim().parse::<f64>().ok().filter(|s| *s > 0.0).map_or(50_000.0, |s| (s * 2.0).max(50_000.0));
        out.push(ConfigCase::DigestsLost { size, lost, untracked_share: share, room: format!("{room:.0}") });
    }
    if input.truncated_digests >= 3 && number(settings, "max_digest_length").is_some_and(|length| length <= 1024.0) {
        out.push(ConfigCase::DigestLength { truncated: input.truncated_digests });
    }
    if let Some((waits, hours)) = input.buffer_pool_wait_free.zip(hours)
        && waits.is_finite()
        && waits * 24.0 / hours >= 240.0
    {
        let severity =
            if waits * 24.0 / hours >= 2_400.0 || waits >= 1_000.0 { Severity::Medium } else { Severity::Low };
        out.push(ConfigCase::BufferPoolWaitFree { waits, severity });
    }
    out
}

pub fn word_config(wording: &ConfigWording<'_>, case: ConfigCase<'_>) -> Result<Finding> {
    if wording.server.engine != crate::ID {
        return Err(crate::invalid());
    }

    let name = wording.engine_name();
    Ok(match case {
        ConfigCase::BufferPool { pool, data, hit, reads } => buffer_pool_finding(wording, pool, data, hit, reads)?,
        ConfigCase::SlowQueryLog { lower_already, output } => {
            let mut changes = vec![("slow_query_log", "ON")];
            if !lower_already {
                changes.push(("long_query_time", "1"));
            }
            if let Some(output) = output.as_deref() {
                changes.push(("log_output", output));
            }
            let change = (wording.change_settings)(&changes);
            let mut fix = vec![t!("check.config.slow_query_log.fix"), change.how];
            if !lower_already {
                fix.push(t!("check.config.slow_query_log.fix_new_connections"));
            }
            let mut f = setting_finding(
                "slow_query_log",
                Severity::Low,
                t!("check.config.slow_query_log.title"),
                t!("check.config.slow_query_log.summary"),
                Fix {
                    summary: fix.join(" "),
                    sql: change.sql,
                    // What the table costs the lock time every check reads: the reason Culprit asks for it said
                    // beside it.
                    cost: culprit_mysql_portable::PROFILE
                        .product(&wording.server.product)
                        .is_some_and(|product| product.slow_log_table_lock_time_counts_run)
                        .then(|| {
                            [
                                t!("check.config.slow_query_log.fix_cost.mariadb_lock_time"),
                                t!("check.config.slow_query_log.fix_cost.leaving_table_out"),
                            ]
                            .join(" ")
                        }),
                },
            )?;
            f.impact.score = 4.0;
            f
        }
        ConfigCase::PerformanceSchemaOff { logged } => {
            let (severity, summary) = if logged {
                (Severity::Medium, t!("check.config.performance_schema.summary_slow_log", server = name))
            } else {
                (Severity::High, t!("check.config.performance_schema.summary", server = name))
            };
            let restart = restart_change(wording, &[("performance_schema", "ON")]);
            // Where it is set ([`restart_change`]): the server configuration file, or a managed service's own control,
            // which needs a reboot.
            let at_next_restart = match wording.server.platform().and_then(|p| p.settings_control()) {
                Some(control) => [
                    t!("check.config.performance_schema.fix.at_next_restart_in_control", control = control),
                    t!("check.config.reboot_needed"),
                ]
                .join(" "),
                None => t!("check.config.performance_schema.fix.at_next_restart_my_cnf"),
            };
            let (fix_summary, sql) = match slow_log_change(wording.settings, wording.change_settings)
                .filter(|_| !logged)
            {
                Some(now) => (
                    [t!("check.config.performance_schema.fix.slow_log_first"), now.how, at_next_restart].join(" "),
                    match (now.sql, restart.sql) {
                        (Some(now), Some(restart)) => Some(format!(
                            "-- Now, no restart (connections opened earlier keep the old threshold):\n{now}\n\n{restart}"
                        )),
                        (now, restart) => now.or(restart),
                    },
                ),
                None => ([t!("check.config.performance_schema.fix.turn_on"), restart.how].join(" "), restart.sql),
            };
            let mut f = setting_finding(
                "performance_schema",
                severity,
                t!("check.config.performance_schema.title"),
                summary,
                Fix { summary: fix_summary, sql, cost: Some(t!("check.config.performance_schema.fix_cost")) },
            )?;
            f.confidence = Confidence::High;
            after_restart(&mut f);
            f
        }
        ConfigCase::StatementsDigest => setting_finding(
            "statements_digest",
            Severity::Medium,
            t!("check.config.statements_digest.title"),
            t!("check.config.statements_digest.summary"),
            Fix {
                summary: t!("check.config.statements_digest.fix"),
                sql: Some(
                    "UPDATE performance_schema.setup_consumers SET ENABLED = 'YES' WHERE NAME = 'statements_digest';"
                        .into(),
                ),
                cost: None,
            },
        )?,
        ConfigCase::DigestsLost { size, lost, untracked_share, room } => {
            let change = restart_change(wording, &[("performance_schema_digests_size", room.as_str())]);
            let mut f = setting_finding(
                "performance_schema_digests_size",
                if untracked_share >= 0.2 { Severity::Medium } else { Severity::Low },
                t!("check.config.digests_lost.title"),
                t!(
                    "check.config.digests_lost.summary",
                    size = size,
                    lost = format::count(lost),
                    untracked = if untracked_share > 0.0 { "yes" } else { "no" },
                    share = format::percent(untracked_share)
                ),
                Fix {
                    summary: [t!("check.config.digests_lost.fix"), change.how].join(" "),
                    sql: Some(match change.sql {
                        Some(restart) => format!(
                            "{restart}\n-- or start over now:\nTRUNCATE TABLE performance_schema.events_statements_summary_by_digest;"
                        ),
                        None => {
                            "-- Start over now:\nTRUNCATE TABLE performance_schema.events_statements_summary_by_digest;"
                                .into()
                        }
                    }),
                    cost: None,
                },
            )?;
            f.confidence = Confidence::High;
            // Digests lost is a status counter: a restart starts it over; after a truncate alone, its growth is what
            // tells.
            f.verify = vec![t!("check.config.digests_lost.verify")];
            f.metrics.push(Metric::said(catalog_key!("check.config.digests_lost.metric.lost"), lost, Unit::Count));
            if untracked_share > 0.0 {
                f.metrics.push(Metric::said(
                    catalog_key!("check.config.digests_lost.metric.untracked"),
                    untracked_share,
                    Unit::Ratio,
                ));
            }
            f
        }
        ConfigCase::DigestLength { truncated } => {
            let change = restart_change(
                wording,
                &[
                    ("max_digest_length", "4096"),
                    ("performance_schema_max_digest_length", "4096"),
                    ("performance_schema_max_sql_text_length", "4096"),
                ],
            );
            let mut f = setting_finding(
                "max_digest_length",
                Severity::Low,
                t!("check.config.digest_length.title", count = truncated.to_string()),
                t!("check.config.digest_length.summary"),
                Fix {
                    summary: [t!("check.config.digest_length.fix"), change.how].join(" "),
                    sql: change.sql,
                    cost: Some(t!("check.config.digest_length.fix_cost")),
                },
            )?;
            f.confidence = Confidence::Medium;
            // The statements already cut off stay as they were recorded: only those recorded after the restart are
            // whole.
            f.verify = vec![t!("check.config.digest_length.verify")];
            f
        }
        ConfigCase::BufferPoolWaitFree { waits, severity } => {
            let count = format::count(waits);
            let mut f = setting_finding(
                "innodb_buffer_pool_wait_free",
                severity,
                t!("check.config.buffer_pool_wait_free.title", n = waits, count = &count),
                t!("check.config.buffer_pool_wait_free.summary", count = &count, since = wording.since.render()),
                Fix { summary: t!("check.config.buffer_pool_wait_free.fix"), sql: None, cost: None },
            )?;
            f.confidence = Confidence::Medium;
            f.metrics.push(Metric::said(
                catalog_key!("check.config.buffer_pool_wait_free.metric.waits"),
                waits,
                Unit::Count,
            ));
            f.verify = vec![t!("check.config.buffer_pool_wait_free.verify")];
            f
        }
    })
}

fn buffer_pool_finding(
    wording: &ConfigWording<'_>,
    pool: f64,
    data: f64,
    hit: f64,
    reads: Option<f64>,
) -> Result<Finding> {
    // Both counters cover all databases; neither measures this database's delays.
    let severity = Severity::Low;
    let name = wording.engine_name();
    let mut f = setting_finding(
        "innodb_buffer_pool_size",
        severity,
        t!("check.config.buffer_pool.title", share = format::percent((100.0 - hit) / 100.0)),
        t!(
            "check.config.buffer_pool.summary",
            pool = format::bytes(pool),
            data = format::bytes(data),
            server = name,
            hit = format::percent(hit / 100.0),
            measured = if reads.is_some() { "yes" } else { "no" },
            reads = reads.map(format::count).unwrap_or_default()
        ),
        Fix {
            summary: match wording.server.platform() {
                Some(platform) => t!(
                    "check.config.buffer_pool.fix_managed",
                    controlled = if platform.settings_control().is_some() { "yes" } else { "no" },
                    control = platform.settings_control().unwrap_or_default(),
                    platform = platform.label_in(&culprit_mysql_portable::PROFILE)
                ),
                None => t!("check.config.buffer_pool.fix"),
            },
            sql: None,
            cost: Some(t!("check.config.buffer_pool.fix_cost")),
        },
    )?;
    // The hit ratio counts since the server started: a pool resized online still carries its misses from before.
    f.verify = vec![t!("check.config.buffer_pool.verify", hit = format::percent(hit / 100.0), server = name)];
    f.metrics.push(Metric::said(catalog_key!("check.config.buffer_pool.metric.from_memory"), hit / 100.0, Unit::Ratio));
    if let Some(r) = reads {
        f.metrics.push(Metric::said(catalog_key!("check.config.buffer_pool.metric.from_disk"), r, Unit::Count));
    }
    f.confidence = Confidence::Medium;
    Ok(f)
}

fn slow_log_change(settings: &[SettingRow], change: &SettingsChange<'_>) -> Option<SettingChange> {
    let mut changes: Vec<(&str, String)> = Vec::new();
    if value(settings, &["userstat"]).is_some_and(|v| !is_on(v)) {
        changes.push(("userstat", "ON".into()));
    }
    if value(settings, &["slow_query_log"]).is_some_and(|v| !is_on(v)) {
        changes.push(("slow_query_log", "ON".into()));
    }
    let output = value(settings, &["log_output"]).unwrap_or("FILE").trim().to_ascii_uppercase();
    if !output.split(',').any(|o| o.trim() == "TABLE") {
        let output =
            if output.is_empty() || output == "NONE" { "TABLE".to_string() } else { format!("{output},TABLE") };
        changes.push(("log_output", output));
    }
    if number(settings, "long_query_time").is_none_or(|t| t > 1.0) {
        changes.push(("long_query_time", "0.1".into()));
    }
    let changes: Vec<(&str, &str)> = changes.iter().map(|(n, v)| (*n, v.as_str())).collect();
    (!changes.is_empty()).then(|| change(&changes))
}

fn restart_change(wording: &ConfigWording<'_>, changes: &[(&str, &str)]) -> SettingChange {
    let managed = (wording.change_settings)(changes);
    if managed.sql.is_none() {
        return SettingChange { how: [managed.how, t!("check.config.reboot_needed")].join(" "), sql: None };
    }
    let lines: Vec<String> = changes.iter().map(|(n, v)| format!("{n} = {v}")).collect();
    SettingChange {
        how: t!("check.config.my_cnf_and_restart"),
        sql: Some(format!("-- In the server configuration (my.cnf), then restart:\n[mysqld]\n{}", lines.join("\n"))),
    }
}

#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ClusterReading {
    pub ready: Option<bool>,
    pub connected: Option<bool>,
    pub primary_component: Option<bool>,
    pub local_state: Option<String>,
    pub flow_control_paused: Option<f64>,
}

pub struct ClusterNode {
    health: ClusterReading,
    unavailable: bool,
    paused: Option<f64>,
}

impl ClusterNode {
    fn verdict(&self) -> (Severity, Actionability) {
        if self.unavailable {
            (Severity::Medium, Actionability::NeedsAttention)
        } else {
            (Severity::Low, Actionability::Information)
        }
    }
}

impl From<&GaleraRow> for ClusterReading {
    fn from(health: &GaleraRow) -> Self {
        Self {
            ready: health.ready,
            connected: health.connected,
            primary_component: health.primary_component,
            local_state: health.local_state.clone(),
            flow_control_paused: health.flow_control_paused,
        }
    }
}

fn decide_cluster_reading(health: ClusterReading) -> Option<ClusterNode> {
    let unavailable =
        health.ready == Some(false) || health.connected == Some(false) || health.primary_component == Some(false);
    let paused = health.flow_control_paused.filter(|ratio| ratio.is_finite() && (0.0..=1.0).contains(ratio));
    (unavailable || paused.is_some_and(|ratio| ratio >= 0.1)).then_some(ClusterNode { health, unavailable, paused })
}

pub struct ClusterHealthDiagnosis {
    declaration: CheckDecl,
    health: Contributed<Option<ClusterReading>>,
}

impl ClusterHealthDiagnosis {
    pub fn bind(health: Contributed<Option<ClusterReading>>) -> Self {
        let mut declaration =
            CheckDecl::new(CheckId::parse("cluster-health").expect("declared check ID"), Category::Configuration);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.requires = &[Requirement::Source(crate::reads::sources::CLUSTER_HEALTH.name)];
        declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
        Self { declaration, health }
    }
}

impl Diagnosis for ClusterHealthDiagnosis {
    type Case<'s> = ClusterNode;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let health = scan.contribution(&self.health)?.clone();
        let database = &scan.server().database;
        Ok(health
            .and_then(decide_cluster_reading)
            .map(|node| Decision {
                subject_key: database.clone(),
                subject: subject(SubjectKind::Database, database),
                evidence: Evidence {
                    metrics: node
                        .paused
                        .into_iter()
                        .map(|paused| {
                            culprit_check_kit::workload_finding::number(
                                catalog_key!("check.cluster_health.metric.paused"),
                                paused,
                                Unit::Ratio,
                            )
                        })
                        .collect(),
                    ..Evidence::default()
                },
                facts: Default::default(),
                rate_basis: RateBasis::ObservedTotal,
                tense: Tense::Current,
                case: node,
            })
            .into_iter()
            .collect())
    }

    fn verdict(&self, case: &ClusterNode) -> Verdict {
        let (severity, actionability) = case.verdict();
        Verdict { severity, actionability, confidence: Confidence::High, category: Category::Configuration }
    }

    fn word(&self, _: &Wording<'_>, case: &ClusterNode) -> Words {
        cluster_health_words(case)
    }
}

culprit_check_kit::diagnose!(ClusterHealthDiagnosis);

#[cfg(test)]
pub(crate) fn cluster_check_words(row: &GaleraRow) -> Option<(Words, Severity, Actionability)> {
    let node = decide_cluster_reading(row.into())?;
    let (severity, actionability) = node.verdict();
    Some((cluster_health_words(&node), severity, actionability))
}

fn cluster_health_words(node: &ClusterNode) -> Words {
    let c = &node.health;
    Words {
        title: if node.unavailable {
            t!("check.cluster_health.title.unavailable")
        } else {
            t!("check.cluster_health.title.flow_control")
        },
        summary: [
            t!(
                "check.cluster_health.summary.status",
                ready = flag(c.ready),
                connected = flag(c.connected),
                primary = flag(c.primary_component)
            ),
            match c.local_state.as_deref() {
                Some(state) => t!("check.cluster_health.summary.local_state", state = state),
                None => t!("check.cluster_health.summary.local_state_unknown"),
            },
            if node.unavailable {
                t!("check.cluster_health.summary.unavailable")
            } else {
                t!("check.cluster_health.summary.flow_control")
            },
        ]
        .join(" "),
        impact_label: if node.unavailable {
            t!("check.cluster_health.impact.unavailable")
        } else {
            t!("check.cluster_health.impact.flow_control")
        },
        metric_labels: node.paused.into_iter().map(|_| t!("check.cluster_health.metric.paused")).collect(),
        fix: Some(Fix { summary: t!("check.cluster_health.fix"), sql: None, cost: None }),
        verify: vec![t!("check.cluster_health.verify")],
        ..Words::default()
    }
}

/// A status the node reports, as the summary's `select` reads it.
fn flag(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

#[derive(Clone)]
pub struct LockQuery {
    pub id: String,
    pub handle: culprit_check_kit::statement_handle::Handle,
    pub total_time_ms: f64,
    pub lock_time_ms: f64,
    /// From the admitted SQL grammar/isolation decision and the source's native lock-time semantics.
    pub eligible: bool,
}
pub struct LockInput<'s> {
    pub counter_hours: Option<f64>,
    pub waits: Option<f64>,
    pub waits_are_per_hour: bool,
    pub total_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub workload_hours: Option<f64>,
    pub workload_ms: Option<f64>,
    pub queries: &'s [LockQuery],
}

pub struct RowLockWaits {
    count: f64,
    total_ms: f64,
    avg_ms: f64,
    per_hour_ms: f64,
    share: Option<f64>,
    top: Option<LockQuery>,
    owns_top: bool,
    severity: Severity,
}

impl RowLockWaits {
    pub fn verdict(&self) -> Severity {
        self.severity
    }
}

pub fn decide_row_lock_waits(input: &LockInput<'_>) -> Option<RowLockWaits> {
    let hours = counter_hours(input.counter_hours)?;
    let waits = input.waits.filter(|v| v.is_finite() && *v >= 0.0)?;
    let total_ms = input.total_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
    let avg_ms = input.avg_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
    let count = if input.waits_are_per_hour { waits * hours } else { waits };
    let per_hour_ms = total_ms / hours;
    if per_hour_ms < MINUTE_MS {
        return None;
    }
    let share = counter_hours(input.workload_hours)
        .zip(input.workload_ms.filter(|total| total.is_finite() && *total > 0.0))
        .map(|(hours, total)| per_hour_ms / (total / hours));
    let top = input
        .queries
        .iter()
        .filter(|query| query.eligible && query.lock_time_ms.is_finite() && query.lock_time_ms > 0.0)
        .max_by(|a, b| a.lock_time_ms.total_cmp(&b.lock_time_ms))
        .map(|query| (query, query.lock_time_ms));
    let named =
        top.filter(|(query, ms)| query.total_time_ms > 0.0 && ms / query.total_time_ms >= 0.5).map(|(query, _)| query);
    let severity = if named.is_some() && (per_hour_ms >= 10.0 * MINUTE_MS || share.is_some_and(|share| share >= 0.1)) {
        Severity::Medium
    } else {
        Severity::Low
    };
    Some(RowLockWaits {
        count,
        total_ms,
        avg_ms,
        per_hour_ms,
        share,
        top: top.map(|(query, _)| query.clone()),
        owns_top: named.is_some(),
        severity,
    })
}

pub struct RowLockWaitsDiagnosis {
    declaration: CheckDecl,
    readings: Contributed<BTreeMap<usize, f64>>,
    handle: fn(&culprit_model::workload::QueryStat) -> culprit_check_kit::statement_handle::Handle,
}

impl RowLockWaitsDiagnosis {
    pub fn bind(
        readings: Contributed<BTreeMap<usize, f64>>,
        handle: fn(&culprit_model::workload::QueryStat) -> culprit_check_kit::statement_handle::Handle,
    ) -> Self {
        use culprit_model::resources::signal_id;
        let mut declaration =
            CheckDecl::new(CheckId::parse("row-lock-waits").expect("declared check ID"), Category::Queries);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.requires = &[Requirement::Observed(|scan| {
            scan.base().fields().pressure.as_ref().is_some_and(|p| p.signal(signal_id::ROW_LOCK_AVG).is_some())
        })];
        Self { declaration, readings, handle }
    }
}

impl Diagnosis for RowLockWaitsDiagnosis {
    type Case<'s> = RowLockFinding;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        use culprit_model::resources::signal_id;
        let readings = scan.contribution(&self.readings)?;
        let fields = scan.base().fields();
        let Some(pressure) = &fields.pressure else { return Ok(Vec::new()) };
        let waits = pressure.signal(signal_id::ROW_LOCK_WAITS);
        let workload = fields.workload.as_ref();
        let queries = readings
            .iter()
            .map(|(position, lock_time_ms)| {
                let query = workload
                    .and_then(|w| w.queries.get(*position))
                    .ok_or(culprit_model::EngineRefusal::InvalidSource)?;
                Ok(LockQuery {
                    id: query.id.clone(),
                    handle: (self.handle)(query),
                    total_time_ms: query.total_time_ms,
                    lock_time_ms: *lock_time_ms,
                    eligible: true,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let Some(waits) = decide_row_lock_waits(&LockInput {
            counter_hours: pressure.uptime_hours,
            waits: waits.map(|s| s.value),
            waits_are_per_hour: waits.is_some_and(|s| s.unit == culprit_model::resources::SignalUnit::PerHour),
            total_ms: pressure.signal(signal_id::ROW_LOCK_TIME).map(|s| s.value),
            avg_ms: pressure.signal(signal_id::ROW_LOCK_AVG).map(|s| s.value),
            workload_hours: workload.and_then(culprit_model::workload::Workload::measurement_hours),
            workload_ms: workload.map(|w| w.total_time_ms),
            queries: &queries,
        }) else {
            return Ok(Vec::new());
        };
        let refs = waits
            .top
            .as_ref()
            .filter(|_| waits.owns_top)
            .map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None })
            .into_iter()
            .collect();
        let number = culprit_check_kit::workload_finding::number;
        let profile = scan.engine().spec();
        let product = profile.product(&scan.server().product).map_or_else(|| profile.label(), |p| p.label);
        Ok(vec![Decision {
            subject_key: "server".into(),
            subject: subject(SubjectKind::Database, &scan.server().database),
            evidence: Evidence {
                metrics: vec![
                    number(catalog_key!("check.row_lock_waits.metric.waits"), waits.count, Unit::Count),
                    number(catalog_key!("check.row_lock_waits.metric.time"), waits.total_ms, Unit::Ms),
                    number(catalog_key!("check.row_lock_waits.metric.average"), waits.avg_ms, Unit::Ms),
                ],
                queries: refs,
                ..Default::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: RowLockFinding { waits, product, uptime_hours: pressure.uptime_hours },
        }])
    }

    fn verdict(&self, case: &RowLockFinding) -> Verdict {
        Verdict {
            severity: case.waits.verdict(),
            confidence: Confidence::Medium,
            category: Category::Queries,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &RowLockFinding) -> Words {
        row_lock_words(&case.waits, case.product, case.uptime_hours)
    }
}

culprit_check_kit::diagnose!(RowLockWaitsDiagnosis);

pub struct RowLockFinding {
    waits: RowLockWaits,
    product: &'static str,
    uptime_hours: Option<f64>,
}

fn row_lock_words(r: &RowLockWaits, engine: &str, uptime_hours: Option<f64>) -> Words {
    let total = total_wait(r.total_ms);
    let average = format::duration(r.avg_ms);
    let title = t!(
        "check.row_lock_waits.title",
        total = &total,
        since = uptime(engine, uptime_hours, false),
        average = &average
    );
    let since = uptime(engine, uptime_hours, true);
    let (count, per_hour) = (format::count(r.count), format::duration(r.per_hour_ms));
    let mut summary = vec![match r.share {
        Some(s) => t!(
            "check.row_lock_waits.summary.waits_share",
            since = since,
            count = count,
            total = &total,
            average = &average,
            per_hour = per_hour,
            share = format::percent(s.min(9.99))
        ),
        None => t!(
            "check.row_lock_waits.summary.waits",
            since = since,
            count = count,
            total = &total,
            average = &average,
            per_hour = per_hour
        ),
    }];
    if let Some(q) = &r.top {
        summary.push(t!(
            "check.row_lock_waits.summary.longest",
            query = q.handle.words(),
            time = format::duration(q.lock_time_ms)
        ));
    }
    summary.push(t!("check.row_lock_waits.summary.causes"));
    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.row_lock_waits.impact", per_hour = format::duration(r.per_hour_ms)),
        metric_labels: vec![
            t!("check.row_lock_waits.metric.waits"),
            t!("check.row_lock_waits.metric.time"),
            t!("check.row_lock_waits.metric.average"),
        ],
        caveats: vec![t!("check.row_lock_waits.caveat.server_wide", engine = engine)],
        fix: Some(Fix { summary: t!("check.row_lock_waits.fix"), sql: None, cost: None }),
        verify: vec![t!(
            "check.row_lock_waits.verify",
            waits = t!("core.dashboard.tile.waits"),
            now = t!("core.dashboard.tile.now")
        )],
        ..Words::default()
    }
}

fn uptime(r: &RowLockWaits<'_>, opening: bool) -> String {
    let engine = engine;
    match (r.uptime_hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format!("{n}"))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format!("{n}"))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format!("{n}"))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format!("{n}"))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!("common.since_started.minutes_opening", engine = engine, n = n, minutes = format!("{n}"))
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format!("{n}"))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}

fn total_wait(ms: f64) -> String {
    let seconds = (ms / 1_000.0).round();
    if !(60.0..3_600.0).contains(&seconds) {
        return format::duration(ms);
    }
    let (minutes, rest) = ((seconds / 60.0).floor(), seconds % 60.0);
    if rest == 0.0 { format!("{minutes:.0} min") } else { format!("{minutes:.0} min {rest:.0} s") }
}

/// Facts projected from an admitted plan. The owner chooses candidates and combines the observed catalog evidence.
pub struct HistogramStep {
    pub schema: String,
    pub table: String,
    pub rows: Option<f64>,
    pub predicate_columns: Vec<String>,
    pub index_key_parts: Vec<String>,
    pub estimated_filtered_percent: Option<f64>,
    pub conditions: usize,
    /// A scan of the only table referenced by this plan.
    pub one_table_scan: bool,
    pub has_possible_key: bool,
    /// Columns the outer statement orders or groups on, using the admitted SQL grammar.
    pub ordering_columns: Vec<String>,
}

pub struct HistogramCatalog<'s> {
    pub indexes: &'s [IndexStat],
    /// Collected empty metadata still authorizes a claim about a missing histogram.
    pub histograms: Option<&'s [crate::catalog::CatalogRow]>,
}

impl HistogramCatalog<'_> {
    fn leads_index(&self, step: &HistogramStep, column: &str) -> bool {
        self.indexes.iter().any(|index| {
            index.schema.eq_ignore_ascii_case(&step.schema)
                && index.table.eq_ignore_ascii_case(&step.table)
                && index.key_names().first().is_some_and(|key| key.eq_ignore_ascii_case(column))
        })
    }

    fn has_histogram(histograms: &[crate::catalog::CatalogRow], table: &str, column: &str) -> bool {
        histograms.iter().any(|fact| {
            matches!(fact,
            crate::catalog::CatalogRow::Histogram { table: relation, column: key, .. }
                if relation.eq_ignore_ascii_case(table) && key.eq_ignore_ascii_case(column))
        })
    }
}

pub struct HistogramQuery {
    pub id: String,
    pub handle: Message,
    pub total_time_ms: f64,
    pub steps: Vec<HistogramStep>,
}
pub struct QueryImpact {
    pub share: f64,
    pub per_day_ms: Option<f64>,
    /// Grade on the same measurement basis as the share.
    pub measured_grade: Severity,
}
pub struct GuessedFilter<'s> {
    pub schema: String,
    pub table: String,
    pub columns: Vec<String>,
    pub guess: f64,
    pub queries: Vec<&'s HistogramQuery>,
    pub histogram_strategy: HistogramStrategy,
    pub severity: Severity,
    pub impact: Option<QueryImpact>,
}

pub fn decide_missing_histograms<'s>(
    queries_with_admitted_plans: &'s [HistogramQuery],
    catalog: &HistogramCatalog<'_>,
    strategy: HistogramStrategy,
    impact: impl Fn(&[&HistogramQuery]) -> Option<QueryImpact>,
) -> Vec<GuessedFilter<'s>> {
    let Some(histograms) = catalog.histograms else {
        return Vec::new();
    };
    let mut queries = queries_with_admitted_plans.iter().collect::<Vec<_>>();
    queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
    let mut by_table = BTreeMap::<(String, String), (Vec<String>, f64, Vec<&HistogramQuery>)>::new();
    for query in queries.into_iter().take(20) {
        for step in &query.steps {
            if step.rows.unwrap_or(0.0) < 1_000.0 || !crate::label(&step.schema) || !crate::label(&step.table) {
                continue;
            }
            if step.one_table_scan
                && !step.has_possible_key
                && !step.ordering_columns.iter().any(|column| catalog.leads_index(step, column))
            {
                continue;
            }
            let candidates = step
                .predicate_columns
                .iter()
                .filter(|column| {
                    crate::label(column)
                        && !catalog.leads_index(step, column)
                        && !HistogramCatalog::has_histogram(histograms, &step.table, column)
                        && !step.index_key_parts.iter().any(|key| key.eq_ignore_ascii_case(column))
                })
                .collect::<Vec<_>>();
            if candidates.is_empty() {
                continue;
            }
            let Some(guess) = step.estimated_filtered_percent else {
                continue;
            };
            let fixed = match strategy {
                HistogramStrategy::AnalyzePersistent => (guess - 100.0).abs() < 0.01,
                HistogramStrategy::AnalyzeUpdateHistogram => {
                    culprit_model::plan::fixed_filtered_guess(guess, step.conditions)
                }
            };
            if !fixed {
                continue;
            }
            let entry = by_table.entry((step.schema.clone(), step.table.clone())).or_default();
            for column in candidates {
                if !entry.0.iter().any(|already| already.eq_ignore_ascii_case(column)) {
                    entry.0.push(column.clone());
                }
            }
            entry.1 = guess;
            if !entry.2.iter().any(|already| already.id == query.id) {
                entry.2.push(query);
            }
        }
    }
    by_table
        .into_iter()
        .map(|((schema, table), (columns, guess, queries))| {
            let impact = impact(&queries);
            let severity = if impact
                .as_ref()
                .is_some_and(|impact| impact.share >= 0.05 && impact.measured_grade >= Severity::Medium)
            {
                Severity::Medium
            } else {
                Severity::Low
            };
            GuessedFilter { schema, table, columns, guess, queries, histogram_strategy: strategy, severity, impact }
        })
        .collect()
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().into_iter().flat_map(char::to_uppercase).chain(chars).collect()
}

pub fn word_missing_histogram(engine: &str, guessed: GuessedFilter<'_>) -> Result<Finding> {
    let GuessedFilter { schema, table, columns, guess, queries, histogram_strategy, severity, impact } = guessed;
    let name = format!("{schema}.{table}");
    let mut f = finding("missing-histogram", &name, Category::Maintenance, subject(SubjectKind::Table, &name))?;
    f.facts.focuses_plan_view = true;
    let list = format::list(&columns);
    f.title = match histogram_strategy {
        HistogramStrategy::AnalyzePersistent => {
            t!("check.missing_histogram.title.mariadb", engine = engine, table = &table, columns = &list)
        }
        HistogramStrategy::AnalyzeUpdateHistogram => {
            t!("check.missing_histogram.title.mysql", engine = engine, table = &table, columns = &list)
        }
    };
    // MariaDB doesn't guess a share: without statistics for a column it counts the condition as keeping every row.
    f.summary = match (histogram_strategy, queries.as_slice()) {
        (HistogramStrategy::AnalyzePersistent, [one]) => t!(
            "check.missing_histogram.summary.mariadb_one",
            handle = capitalize(&one.handle.render()),
            table = &table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.0}")
        ),
        (HistogramStrategy::AnalyzePersistent, _) => t!(
            "check.missing_histogram.summary.mariadb_many",
            count = queries.len().to_string(),
            table = &table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.0}")
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, [one]) => t!(
            "check.missing_histogram.summary.mysql_one",
            handle = capitalize(&one.handle.render()),
            table = &table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.2}")
        ),
        (HistogramStrategy::AnalyzeUpdateHistogram, _) => t!(
            "check.missing_histogram.summary.mysql_many",
            count = queries.len().to_string(),
            table = &table,
            columns = &list,
            engine = engine,
            guess = format!("{guess:.2}")
        ),
    };
    f.queries = queries.iter().map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None }).collect();
    if let Some(impact) = impact {
        f.impact = Impact {
            score: impact.share.clamp(0.0, 1.0).sqrt() * 100.0,
            db_time_share: Some(impact.share),
            time_ms_per_day: impact.per_day_ms,
            label: format::database_time_share(impact.share),
            label_key: "support.impact.share".into(),
        };
    }
    f.severity = severity;
    f.impact.score = f.impact.score.max(base_score(severity));
    f.confidence = Confidence::High;
    f.metrics = vec![
        Metric::said_text(catalog_key!("check.missing_histogram.metric.columns"), columns.join(", ")),
        Metric::said(catalog_key!("check.missing_histogram.metric.filtered"), guess / 100.0, Unit::Ratio),
    ];
    let dialect = culprit_mysql_portable::PROFILE.dialect();
    let target = dialect.qualified(&[&schema, &table]);
    f.facts.histogram_columns = columns.clone();
    let quoted = columns.iter().map(|c| dialect.quote(c)).collect::<Vec<_>>().join(", ");
    f.fix = Some(match histogram_strategy {
        HistogramStrategy::AnalyzePersistent => Fix {
            summary: t!("check.missing_histogram.fix.mariadb"),
            sql: Some(format!("ANALYZE TABLE {target} PERSISTENT FOR COLUMNS ({quoted}) INDEXES ();")),
            cost: Some(t!("check.missing_histogram.fix.cost_mariadb")),
        },
        HistogramStrategy::AnalyzeUpdateHistogram => Fix {
            summary: t!("check.missing_histogram.fix.mysql"),
            sql: Some(format!("ANALYZE TABLE {target} UPDATE HISTOGRAM ON {quoted} WITH 64 BUCKETS;")),
            cost: Some(t!("check.missing_histogram.fix.cost_mysql")),
        },
    });
    f.verify = vec![t!("check.missing_histogram.verify")];
    Ok(f)
}

pub fn stopped_replica_advice() -> String {
    t!("check.replica_lag.fix.stopped_mysql")
}
