//! Configuration diagnoses from an admitted MySQL-family scan.
use std::sync::LazyLock;

use culprit_model::{AdviceSql, SettingValue, SuggestedSql};
use culprit_mysql_portable::advice_fragments as frag;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::{Requirement, counter_rate_per_day},
    settings::{CounterClock, setting_decision, setting_words, settings_change as settings_change_in},
    workload_finding::number as numeric,
};
use culprit_model::{
    CheckId, Fix, Profile, Result, ServerInfo, SettingChange, Severity, SnapshotBase, Unit, WorkloadKind, catalog_key,
    finding::{Category, Confidence, FindingCause},
    format,
    resources::signal_id,
    t,
    workload::RATE_MIN_HOURS,
};

fn value<'a>(base: &'a SnapshotBase, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|name| base.setting(name).map(|setting| setting.value.as_str()))
}

fn number(base: &SnapshotBase, name: &str) -> Option<f64> {
    value(base, &[name])?.trim().parse().ok()
}

fn is_on(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}

/// What MySQL's and MariaDB's settings establish, one finding each.
#[derive(Clone)]
pub enum Case<'s> {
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
        output: Option<SettingValue<'static>>,
    },
    /// performance_schema is off; `logged`: Culprit reads the slow query log instead.
    PerformanceSchemaOff {
        logged: bool,
        enable_slow_log: Vec<(&'static str, SettingValue<'static>)>,
    },
    StatementsDigest,
    /// The digest table is full: its size as set, the digests lost, the share of statement time in the anonymous row,
    /// and the size to set.
    DigestsLost {
        size: &'s str,
        lost: f64,
        untracked_share: f64,
        room: i64,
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

fn decide(base: &SnapshotBase) -> Vec<Case<'_>> {
    let mut out = settings(base);
    out.extend(health(base));
    out
}

fn settings(base: &SnapshotBase) -> Vec<Case<'_>> {
    let mut out = Vec::new();
    out.extend(buffer_pool(base));
    // With performance_schema off, its finding already leads with the slow query log.
    let ps_off = value(base, &["performance_schema"]).is_some_and(|v| !is_on(v));
    if value(base, &["slow_query_log"]).is_some_and(|v| !is_on(v)) && !ps_off {
        let output = table_output(base);
        // A second is the threshold to suggest, never a raise: one already lower (0.2 s) logs more and stays.
        let lower_already =
            value(base, &["long_query_time"]).and_then(|v| v.trim().parse::<f64>().ok()).is_some_and(|t| t <= 1.0);
        out.push(Case::SlowQueryLog { lower_already, output });
    }
    out
}

/// A buffer pool smaller than the data is a problem only when reads miss it: a large, mostly cold schema served
/// from memory 99.9% of the time needs nothing. Graded on the hit rate and how much it reads from disk, since the
/// server started (at least an hour of it). The server's memory isn't known, so no size is proposed.
fn buffer_pool(base: &SnapshotBase) -> Option<Case<'_>> {
    let pool = value(base, &["innodb_buffer_pool_size"]).and_then(|v| v.parse::<f64>().ok()).filter(|p| *p > 0.0)?;
    let data = innodb_bytes(base);
    if data < 1024.0 * 1024.0 * 1024.0 || pool >= data * 0.5 {
        return None;
    }
    let pressure = base.fields().pressure.as_ref()?;
    pressure.uptime_hours.filter(|hours| hours.is_finite() && *hours >= RATE_MIN_HOURS)?;
    let hit = pressure.signal(&culprit_model::MetricKey::from_static(signal_id::BUFFER_POOL_HIT)).map(|s| s.value)?;
    if hit >= 99.0 {
        return None;
    }
    let reads = pressure.signal(&culprit_model::MetricKey::from_static(signal_id::BUFFER_POOL_READS)).map(|s| s.value);
    Some(Case::BufferPool { pool, data, hit, reads })
}

fn health(base: &SnapshotBase) -> Vec<Case<'_>> {
    let mut out = Vec::new();
    if value(base, &["performance_schema"]).is_some_and(|v| !is_on(v)) {
        let logged = base.fields().workload.as_ref().is_some_and(|w| w.kind() == Some(WorkloadKind::SlowLog));
        out.push(Case::PerformanceSchemaOff {
            logged,
            enable_slow_log: if logged { Vec::new() } else { slow_log_changes(base) },
        });
        return out;
    }
    if value(base, &["performance_schema.consumer.statements_digest"]).is_some_and(|v| v.eq_ignore_ascii_case("NO")) {
        out.push(Case::StatementsDigest);
    }
    let lost = number(base, "performance_schema_digest_lost").unwrap_or(0.0);
    let untracked_ms = number(base, "performance_schema.untracked_ms").unwrap_or(0.0);
    let total_ms = base.fields().workload.as_ref().map(|w| w.total_time_ms).unwrap_or(0.0);
    if lost > 0.0 || (total_ms > 0.0 && untracked_ms / (total_ms + untracked_ms) >= 0.05) {
        let size = value(base, &["performance_schema_digests_size"]).unwrap_or("10000");
        let untracked_share =
            if total_ms + untracked_ms > 0.0 { untracked_ms / (total_ms + untracked_ms) } else { 0.0 };
        // More room than it has now (-1 is "sized automatically"): 50,000, or twice what it holds.
        let room = size.trim().parse::<f64>().ok().filter(|s| *s > 0.0).map_or(50_000.0, |s| (s * 2.0).max(50_000.0));
        out.push(Case::DigestsLost { size, lost, untracked_share, room: room.round_ties_even() as i64 });
    }
    let truncated = base.queries().iter().filter(|q| q.text.trim_end().ends_with("...")).count();
    if truncated >= 3 && number(base, "max_digest_length").is_some_and(|v| v <= 1024.0) {
        out.push(Case::DigestLength { truncated });
    }
    if let Some(pressure) = &base.fields().pressure
        && let Some(waits) =
            pressure.signal(&culprit_model::MetricKey::from_static("buffer-pool-wait-free")).map(|signal| signal.value)
        && let Some(rate) = counter_rate_per_day(Some(waits), pressure.uptime_hours).filter(|r| *r >= 240.0)
    {
        let severity = if rate >= 2_400.0 || waits >= 1_000.0 { Severity::Medium } else { Severity::Low };
        out.push(Case::BufferPoolWaitFree { waits, severity });
    }
    out
}

fn verdict(case: &Case<'_>) -> Verdict {
    let (severity, confidence) = match *case {
        Case::PerformanceSchemaOff { logged, .. } => {
            (if logged { Severity::Medium } else { Severity::High }, Confidence::High)
        }
        Case::StatementsDigest => (Severity::Medium, Confidence::Medium),
        Case::DigestsLost { untracked_share, .. } => {
            (if untracked_share >= 0.2 { Severity::Medium } else { Severity::Low }, Confidence::High)
        }
        Case::BufferPoolWaitFree { severity, .. } => (severity, Confidence::Medium),
        _ => (Severity::Low, Confidence::Medium),
    };
    Verdict { category: Category::Configuration, severity, confidence, actionability: Default::default() }
}

fn evidence<'s>(case: Case<'s>, clock: CounterClock, profile: &'static Profile) -> Decision<MysqlConfigCase<'s>> {
    let severity = verdict(&case).severity;
    let (key, metrics) = match &case {
        Case::BufferPool { hit, reads, .. } => {
            let mut metrics =
                vec![numeric(catalog_key!("check.config.buffer_pool.metric.from_memory"), *hit / 100.0, Unit::Ratio)];
            metrics.extend(
                reads.map(|reads| {
                    numeric(catalog_key!("check.config.buffer_pool.metric.from_disk"), reads, Unit::Count)
                }),
            );
            ("innodb_buffer_pool_size", metrics)
        }
        Case::SlowQueryLog { .. } => ("slow_query_log", vec![]),
        Case::PerformanceSchemaOff { .. } => ("performance_schema", vec![]),
        Case::StatementsDigest => ("statements_digest", vec![]),
        Case::DigestsLost { lost, untracked_share, .. } => {
            let mut metrics = vec![numeric(catalog_key!("check.config.digests_lost.metric.lost"), *lost, Unit::Count)];
            metrics.extend((*untracked_share > 0.0).then(|| {
                numeric(catalog_key!("check.config.digests_lost.metric.untracked"), *untracked_share, Unit::Ratio)
            }));
            ("performance_schema_digests_size", metrics)
        }
        Case::DigestLength { .. } => ("max_digest_length", vec![]),
        Case::BufferPoolWaitFree { waits, .. } => (
            "innodb_buffer_pool_wait_free",
            vec![numeric(catalog_key!("check.config.buffer_pool_wait_free.metric.waits"), *waits, Unit::Count)],
        ),
    };
    let slow_log = matches!(case, Case::SlowQueryLog { .. });
    let statistics_capture = matches!(
        case,
        Case::PerformanceSchemaOff { .. }
            | Case::StatementsDigest
            | Case::DigestsLost { .. }
            | Case::DigestLength { .. }
    );
    let mut decision = setting_decision(MysqlConfigCase { case, clock, profile }, key, severity);
    decision.evidence.metrics = metrics;
    if statistics_capture {
        decision.facts.cause = Some(FindingCause::StatisticsCapture);
    }
    if slow_log {
        decision.evidence.impact.score = ScoreBasis::Explicit(4.0);
    }
    decision
}

fn words(case: &Case<'_>, server: &ServerInfo, profile: &Profile, clock: CounterClock) -> Words {
    let product = profile.product(&server.product);
    let name = product.map_or_else(|| profile.label(), |product| product.label);
    match *case {
        Case::BufferPool { pool, data, hit, reads } => buffer_pool_words(server, profile, name, pool, data, hit, reads),
        Case::SlowQueryLog { lower_already, ref output } => {
            let mut changes = vec![("slow_query_log", SettingValue::static_fragment(frag::SETTING_ON))];
            if !lower_already {
                changes.push(("long_query_time", SettingValue::number(1)));
            }
            if let Some(output) = output {
                changes.push(("log_output", output.clone()));
            }
            let change = settings_change_in(server, &changes, profile);
            let mut fix = vec![t!("check.config.slow_query_log.fix"), change.how];
            if !lower_already {
                fix.push(t!("check.config.slow_query_log.fix_new_connections"));
            }
            setting_words(
                t!("check.config.slow_query_log.title"),
                t!("check.config.slow_query_log.summary"),
                Fix {
                    summary: fix.join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    // What the table costs the lock time every check reads: the reason Culprit asks for it said
                    // beside it.
                    cost: product.is_some_and(|product| product.slow_log_table_lock_time_counts_run).then(|| {
                        [
                            t!("check.config.slow_query_log.fix_cost.mariadb_lock_time"),
                            t!("check.config.slow_query_log.fix_cost.leaving_table_out"),
                        ]
                        .join(" ")
                    }),
                },
            )
        }
        Case::PerformanceSchemaOff { logged, ref enable_slow_log } => {
            let summary = if logged {
                t!("check.config.performance_schema.summary_slow_log", server = name)
            } else {
                t!("check.config.performance_schema.summary", server = name)
            };
            let restart = restart_change(
                server,
                profile,
                &[("performance_schema", SettingValue::static_fragment(frag::SETTING_ON))],
            );
            // Where it is set ([`restart_change`]): the server configuration file, or a managed service's own control,
            // which needs a reboot.
            let at_next_restart = match server.platform().and_then(culprit_model::Platform::settings_control) {
                Some(control) => [
                    t!("check.config.performance_schema.fix.at_next_restart_in_control", control = control.render()),
                    t!("check.config.reboot_needed"),
                ]
                .join(" "),
                None => t!("check.config.performance_schema.fix.at_next_restart_my_cnf"),
            };
            let now = (!enable_slow_log.is_empty()).then(|| settings_change_in(server, enable_slow_log, profile));
            let (fix_summary, sql) = match now {
                Some(now) => (
                    [t!("check.config.performance_schema.fix.slow_log_first"), now.how, at_next_restart].join(" "),
                    match (now.sql, restart.sql) {
                        (Some(now), Some(restart)) => {
                            let mut sql = AdviceSql::builder();
                            sql.fragment(frag::NOW_GUIDANCE)
                                .push_advice(now)
                                .fragment(frag::NEWLINE)
                                .fragment(frag::NEWLINE)
                                .push_advice(restart);
                            Some(sql.build())
                        }
                        (now, restart) => now.or(restart),
                    },
                ),
                None => ([t!("check.config.performance_schema.fix.turn_on"), restart.how].join(" "), restart.sql),
            };
            let mut words = setting_words(
                t!("check.config.performance_schema.title"),
                summary,
                Fix {
                    summary: fix_summary,
                    sql: sql.map(SuggestedSql::advice),
                    cost: Some(t!("check.config.performance_schema.fix_cost")),
                },
            );
            words.verify = vec![t!("check.config.verify.after_restart")];
            words
        }
        Case::StatementsDigest => setting_words(
            t!("check.config.statements_digest.title"),
            t!("check.config.statements_digest.summary"),
            Fix {
                summary: t!("check.config.statements_digest.fix"),
                sql: Some(SuggestedSql::from_fragment(frag::ENABLE_DIGESTS)),
                cost: None,
            },
        ),
        Case::DigestsLost { size, lost, untracked_share, room } => {
            let change =
                restart_change(server, profile, &[("performance_schema_digests_size", SettingValue::number(room))]);
            let mut words = setting_words(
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
                    sql: {
                        let prefix = match change.sql {
                            Some(restart) => restart.concat(AdviceSql::from_fragment(frag::ALTERNATE_RESET_GUIDANCE)),
                            None => AdviceSql::from_fragment(frag::RESET_GUIDANCE),
                        };
                        Some(SuggestedSql::advice(prefix.concat(AdviceSql::from_fragment(frag::RESET_DIGESTS))))
                    },
                    cost: None,
                },
            );
            // Digests lost is a status counter: a restart starts it over; after a truncate alone, its growth is what
            // tells.
            words.verify = vec![t!("check.config.digests_lost.verify")];
            words.metric_labels.push(t!("check.config.digests_lost.metric.lost"));
            if untracked_share > 0.0 {
                words.metric_labels.push(t!("check.config.digests_lost.metric.untracked"));
            }
            words
        }
        Case::DigestLength { truncated } => {
            let change = restart_change(
                server,
                profile,
                &[
                    ("max_digest_length", SettingValue::number(4096)),
                    ("performance_schema_max_digest_length", SettingValue::number(4096)),
                    ("performance_schema_max_sql_text_length", SettingValue::number(4096)),
                ],
            );
            let mut words = setting_words(
                t!("check.config.digest_length.title", count = truncated.to_string()),
                t!("check.config.digest_length.summary"),
                Fix {
                    summary: [t!("check.config.digest_length.fix"), change.how].join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: Some(t!("check.config.digest_length.fix_cost")),
                },
            );
            // The statements already cut off stay as they were recorded: only those recorded after the restart are
            // whole.
            words.verify = vec![t!("check.config.digest_length.verify")];
            words
        }
        Case::BufferPoolWaitFree { waits, .. } => {
            let count = format::count(waits);
            let mut words = setting_words(
                t!("check.config.buffer_pool_wait_free.title", n = waits, count = &count),
                t!("check.config.buffer_pool_wait_free.summary", count = &count, since = clock.words()),
                Fix { summary: t!("check.config.buffer_pool_wait_free.fix"), sql: None, cost: None },
            );
            words.metric_labels.push(t!("check.config.buffer_pool_wait_free.metric.waits"));
            words.verify = vec![t!("check.config.buffer_pool_wait_free.verify")];
            words
        }
    }
}

fn buffer_pool_words(
    server: &ServerInfo,
    profile: &Profile,
    name: &str,
    pool: f64,
    data: f64,
    hit: f64,
    reads: Option<f64>,
) -> Words {
    let mut words = setting_words(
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
            summary: match server.platform() {
                Some(platform) => {
                    let control = platform.settings_control();
                    t!(
                        "check.config.buffer_pool.fix_managed",
                        controlled = if control.is_some() { "yes" } else { "no" },
                        control = control.map(|spec| spec.render()).unwrap_or_default(),
                        platform = platform.label_in(profile)
                    )
                }
                None => t!("check.config.buffer_pool.fix"),
            },
            sql: None,
            cost: Some(t!("check.config.buffer_pool.fix_cost")),
        },
    );
    // The hit ratio counts since the server started: a pool resized online still carries its misses from before.
    words.verify = vec![t!("check.config.buffer_pool.verify", hit = format::percent(hit / 100.0), server = name)];
    words.metric_labels.push(t!("check.config.buffer_pool.metric.from_memory"));
    if reads.is_some() {
        words.metric_labels.push(t!("check.config.buffer_pool.metric.from_disk"));
    }
    words
}

/// Preserve destinations already configured by the operator. They remain private even
/// when adding the product-chosen TABLE destination to the same literal.
fn table_output(base: &SnapshotBase) -> Option<SettingValue<'static>> {
    let Some(output) = value(base, &["log_output"]) else {
        return Some(SettingValue::static_fragment(frag::FILE_TABLE_OUTPUT));
    };
    let output = output.trim().to_ascii_uppercase();
    if output.split(',').any(|entry| entry.trim() == "TABLE") {
        None
    } else if output.is_empty() || output == "NONE" {
        Some(SettingValue::static_fragment(frag::TABLE_OUTPUT))
    } else {
        Some(SettingValue::user(format!("{output},TABLE")))
    }
}

/// The settings that have the server log slow statements to the table Culprit reads (and, on MariaDB, count index
/// reads), without a restart. Empty when the existing log already does this.
fn slow_log_changes(base: &SnapshotBase) -> Vec<(&'static str, SettingValue<'static>)> {
    let mut changes = Vec::new();
    for name in ["userstat", "slow_query_log"] {
        if value(base, &[name]).is_some_and(|v| !is_on(v)) {
            changes.push((name, SettingValue::static_fragment(frag::SETTING_ON)));
        }
    }
    if let Some(output) = table_output(base) {
        changes.push(("log_output", output));
    }
    if number(base, "long_query_time").is_none_or(|t| t > 1.0) {
        changes.push(("long_query_time", SettingValue::static_fragment(frag::TENTH_SECOND)));
    }
    changes
}

/// Settings read only at startup: the server configuration (my.cnf) and a restart on a server you manage; the
/// platform's control and a reboot on a managed one.
fn restart_change(server: &ServerInfo, profile: &Profile, changes: &[(&str, SettingValue<'_>)]) -> SettingChange {
    let managed = settings_change_in(server, changes, profile);
    if managed.sql.is_none() {
        return SettingChange { how: [managed.how, t!("check.config.reboot_needed")].join(" "), sql: None };
    }
    let mut sql = AdviceSql::builder();
    sql.fragment(frag::RESTART_GUIDANCE);
    for (index, (name, value)) in changes.iter().enumerate() {
        if index != 0 {
            sql.fragment(frag::NEWLINE);
        }
        sql.schema_object(*name, culprit_model::AdviceIdentifierQuote::Regular)
            .fragment(frag::SETTING_EQUALS)
            .setting_value_pragma(value);
    }
    SettingChange { how: t!("check.config.my_cnf_and_restart"), sql: Some(sql.build()) }
}

/// Bytes of this database's InnoDB tables: those with a clustered primary key (InnoDB's), and those without a primary
/// key (InnoDB is the default engine). A table whose primary key isn't clustered is another engine's (MyISAM) and has
/// no pages in the buffer pool.
fn innodb_bytes(base: &SnapshotBase) -> f64 {
    base.fields()
        .tables
        .iter()
        .filter(|t| {
            !t.has_primary_key || base.indexes_on(&t.schema, &t.name).any(|i| i.is_primary_key && i.is_clustered)
        })
        .filter_map(|t| t.total_bytes)
        .sum()
}

pub struct MysqlConfigCase<'s> {
    case: Case<'s>,
    clock: CounterClock,
    profile: &'static Profile,
}

pub struct ConfigDiagnosis;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration =
        CheckDecl::new(CheckId::parse("config").expect("registered check id"), Category::Configuration);
    static ENGINES: &[culprit_model::EngineId] = &[crate::ID];
    declaration.applicability = Applicability::Engines(ENGINES);
    declaration.requires = &[Requirement::Source(crate::reads::sources::SETTINGS.name)];
    declaration
});

impl Diagnosis for ConfigDiagnosis {
    type Case<'s> = MysqlConfigCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let base = scan.base();
        let fields = base.fields();
        let profile = scan.engine().spec();
        let clock = CounterClock::observed(
            &fields.server,
            fields.workload.as_ref(),
            fields.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
            fields.taken_at.as_str(),
            profile,
        );
        Ok(decide(base).into_iter().map(|case| evidence(case, clock, profile)).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(&case.case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(&case.case, wording.server(), case.profile, case.clock)
    }
}

culprit_check_kit::diagnose!(ConfigDiagnosis);
