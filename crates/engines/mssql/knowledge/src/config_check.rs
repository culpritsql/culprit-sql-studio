//! SQL Server configuration and Query Store health diagnoses.
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, Verdict, Wording, Words,
    evidence::{complete_workload, query_is_history, severity_for_workload_time},
    query_health::row_versioning_candidate,
    settings::{setting_change, setting_decision, setting_words},
    workload_finding::{number as numeric, rate_per_day_of},
};
use culprit_model::{
    Fix, MetricKey, Profile, Result, ServerInfo, SettingChange, Severity, SnapshotBase, Unit, catalog_key,
    finding::{Category, Confidence},
    format, t, version_at_least,
    waits::WaitClass,
    workload::{Cadence, QueryStat, Workload},
};

use culprit_model::{AdviceFragment, AdviceIdentifierQuote, AdviceSql, AdviceSqlBuilder, SettingValue, SuggestedSql};
use culprit_mssql_portable::advice_fragments as frag;

pub mod query_store;
pub mod subjects;

pub(crate) fn alter_database(database: &str) -> AdviceSqlBuilder {
    let mut sql = AdviceSql::builder();
    sql.fragment(frag::ALTER_DATABASE).identifier(database, AdviceIdentifierQuote::Engine);
    sql
}

pub(crate) fn database_option(database: &str, option: AdviceFragment) -> SuggestedSql {
    let mut sql = alter_database(database);
    sql.fragment(option);
    SuggestedSql::advice(sql.build())
}

fn database_limit(database: &str, option: AdviceFragment, limit: i64, suffix: AdviceFragment) -> SuggestedSql {
    let mut sql = alter_database(database);
    sql.fragment(option).number(limit).fragment(suffix);
    SuggestedSql::advice(sql.build())
}

fn value<'a>(base: &'a SnapshotBase, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|name| base.setting(name).map(|setting| setting.value.as_str()))
}

fn number(base: &SnapshotBase, name: &str) -> Option<f64> {
    value(base, &[name])?.trim().parse().ok()
}

/// A SQL Server server option through [`setting_change`]: `sp_configure` with advanced options shown (it refuses
/// them otherwise) on a server you manage or a Managed Instance; the DB parameter group on RDS.
pub(crate) fn advanced_option(mut change: SettingChange) -> SettingChange {
    change.sql = change.sql.map(|sql| AdviceSql::from_fragment(frag::SHOW_ADVANCED_OPTIONS).concat(sql));
    change
}

fn text_metric(key: &str, value: impl Into<String>) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("registered metric key")),
        value: MetricValue::Text(value.into()),
    }
}

fn map_case<T, U>(decision: Decision<T>, map: impl FnOnce(T) -> U) -> Decision<U> {
    let Decision { case, subject_key, subject, evidence, facts, rate_basis, tense } = decision;
    Decision { case: map(case), subject_key, subject, evidence, facts, rate_basis, tense }
}

/// What SQL Server's settings establish, one finding each.
#[derive(Clone)]
pub enum Case<'s> {
    ReadCommittedSnapshot(Rcsi<'s>),
    /// AUTO_CREATE_STATISTICS (`create`) or AUTO_UPDATE_STATISTICS off.
    AutoStatistics {
        create: bool,
    },
    /// The database's compatibility level, two or more behind the newest the server (or the service: `cloud`) offers.
    CompatibilityLevel {
        level: u32,
        latest: u32,
        cloud: Option<&'s str>,
    },
    CostThreshold,
    LegacyCardinalityEstimation,
    /// MAXDOP 0 on more than 8 processors: the cap to set, and whether it can be set for this database alone.
    Maxdop {
        cpus: f64,
        nodes: f64,
        per_node: Option<f64>,
        cap: f64,
        scoped: bool,
    },
}

fn settings<'s>(scan: &Scan<'s>) -> Vec<Case<'s>> {
    let base = scan.base();
    let fields = base.fields();
    let mut out = Vec::new();
    if crate::catalog::settings::read_committed_snapshot(&fields.settings) == Some(false) {
        out.push(Case::ReadCommittedSnapshot(read_committed_snapshot(scan)));
    }

    for (name, create) in [("is_auto_create_stats_on", true), ("is_auto_update_stats_on", false)] {
        if crate::catalog::settings::SettingsCatalog::Database.switch(&fields.settings, name) == Some(false) {
            out.push(Case::AutoStatistics { create });
        }
    }

    if let Some(level) = value(base, &["compatibility_level"]).and_then(|v| v.parse::<u32>().ok()) {
        let latest = latest_compat(&fields.server);
        const MINIMUM_COMPATIBILITY_GAP: u32 = 20;
        if latest.saturating_sub(level) >= MINIMUM_COMPATIBILITY_GAP {
            let cloud =
                fields.server.cloud.as_deref().filter(|_| fields.server.platform().is_some_and(|p| p.is_azure()));
            out.push(Case::CompatibilityLevel { level, latest, cloud });
        }
    }

    // Read where the server's options can be read (not Azure SQL Database). The threshold decides which plans go
    // parallel, so where nothing can (MAXDOP 1, one processor) it changes nothing.
    let ctfp = value(base, &["cost threshold for parallelism"]).and_then(|v| v.parse::<f64>().ok());
    if ctfp.is_some_and(|v| v <= 5.0) && runs_in_parallel(base) == Some(true) {
        out.push(Case::CostThreshold);
    }
    out
}

fn health(base: &SnapshotBase) -> Vec<Case<'_>> {
    let fields = base.fields();
    let mut out = Vec::new();
    if crate::catalog::settings::SettingsCatalog::Scoped.switch(&fields.settings, "LEGACY_CARDINALITY_ESTIMATION")
        == Some(true)
    {
        out.push(Case::LegacyCardinalityEstimation);
    }

    // MAXDOP 0 lets a query use every processor. Up to 8 per NUMA node that is what Microsoft recommends anyway, so it
    // matters only on a bigger server, which the scan has to know.
    let server_maxdop = number(base, "max degree of parallelism");
    let db_maxdop = number(base, "MAXDOP");
    let cpus = fields.pressure.as_ref().and_then(|p| p.cpus);
    let nodes = fields.pressure.as_ref().and_then(|p| p.numa_nodes).unwrap_or(1.0).max(1.0);
    let per_node = cpus.map(|c| (c / nodes).floor());
    // Without a cap for each database, it's the server's. Where the database can have one that wasn't read, it may be there.
    let scoped = has_scoped_configuration(&fields.server);
    if server_maxdop == Some(0.0)
        && db_maxdop.map_or(!scoped, |v| v == 0.0)
        && let Some(cpus) = cpus.filter(|c| *c > 8.0)
    {
        out.push(Case::Maxdop { cpus, nodes, per_node, cap: per_node.unwrap_or(8.0).clamp(1.0, 8.0), scoped });
    }
    out
}

fn verdict(case: &Case<'_>) -> Verdict {
    let (severity, confidence) = match *case {
        Case::AutoStatistics { create: true } => (Severity::Medium, Confidence::Medium),
        Case::AutoStatistics { create: false } => (Severity::High, Confidence::Medium),
        Case::CompatibilityLevel { .. } | Case::LegacyCardinalityEstimation | Case::Maxdop { .. } => {
            (Severity::Low, Confidence::Low)
        }
        Case::ReadCommittedSnapshot(Rcsi { evidence: RcsiEvidence::AggregateReadLocks { severity }, .. }) => {
            (severity, Confidence::Medium)
        }
        _ => (Severity::Low, Confidence::Medium),
    };
    Verdict { category: Category::Configuration, severity, confidence, actionability: Default::default() }
}

fn evidence(case: Case<'_>) -> Decision<Case<'_>> {
    let severity = verdict(&case).severity;
    let (key, metric) = match case {
        Case::AutoStatistics { create: true } => (subjects::AUTO_CREATE_STATISTICS, None),
        Case::AutoStatistics { create: false } => (subjects::AUTO_UPDATE_STATISTICS, None),
        Case::CompatibilityLevel { level, .. } => (
            subjects::COMPATIBILITY_LEVEL,
            Some(text_metric(catalog_key!("check.config.compatibility_level.metric.current"), level.to_string())),
        ),
        Case::CostThreshold => (subjects::COST_THRESHOLD, None),
        Case::LegacyCardinalityEstimation => (subjects::LEGACY_CARDINALITY, None),
        Case::Maxdop { cpus, .. } => {
            (subjects::MAXDOP, Some(numeric(catalog_key!("check.config.maxdop.metric.processors"), cpus, Unit::Count)))
        }
        Case::ReadCommittedSnapshot(ref case) => (
            subjects::READ_COMMITTED_SNAPSHOT,
            matches!(case.evidence, RcsiEvidence::AggregateReadLocks { .. }).then(|| {
                numeric(
                    catalog_key!("check.config.read_committed_snapshot.metric.reads_waiting"),
                    case.lock_ms,
                    Unit::Ms,
                )
            }),
        ),
    };
    let mut decision = setting_decision(case, key, severity);
    decision.evidence.metrics.extend(metric);
    decision
}

fn words(case: &Case<'_>, wording: &Wording<'_>, workload: Option<&Workload>, profile: &Profile, db: &str) -> Words {
    let server = wording.server();
    match *case {
        Case::ReadCommittedSnapshot(ref rcsi) => read_committed_snapshot_words(wording, workload, db, rcsi),
        Case::AutoStatistics { create } => {
            // Some products require statistics they create themselves: SharePoint's content databases run with
            // AUTO_CREATE_STATISTICS off by design.
            let (label, option) = if create {
                ("AUTO_CREATE_STATISTICS", frag::SET_AUTO_CREATE_STATS)
            } else {
                ("AUTO_UPDATE_STATISTICS", frag::SET_AUTO_UPDATE_STATS)
            };
            let mut words = setting_words(
                t!("check.config.auto_statistics.title", setting = label),
                t!("check.config.auto_statistics.summary"),
                Fix {
                    summary: t!("check.config.auto_statistics.fix"),
                    sql: Some(database_option(db, option)),
                    cost: None,
                },
            );
            if create {
                words.caveats.push(t!("check.config.auto_statistics.caveat.vendor"));
            }
            words
        }
        Case::CompatibilityLevel { level, latest, cloud } => {
            let level = format::digits(level.to_string());
            let latest_text = format::digits(latest.to_string());
            let mut words = setting_words(
                t!("check.config.compatibility_level.title", level = &level),
                match cloud {
                    Some(cloud) => t!(
                        "check.config.compatibility_level.summary_service",
                        service = cloud,
                        latest = &latest_text,
                        level = &level
                    ),
                    None => t!("check.config.compatibility_level.summary", latest = &latest_text, level = &level),
                },
                Fix {
                    summary: t!("check.config.compatibility_level.fix"),
                    sql: Some(database_limit(db, frag::SET_COMPATIBILITY, i64::from(latest), frag::SEMICOLON)),
                    cost: None,
                },
            );
            words.metric_labels.push(t!("check.config.compatibility_level.metric.current"));
            words
        }
        Case::CostThreshold => {
            let change = advanced_option(setting_change(
                server,
                "cost threshold for parallelism",
                &SettingValue::number(50),
                profile,
            ));
            setting_words(
                t!("check.config.cost_threshold.title"),
                t!("check.config.cost_threshold.summary"),
                Fix {
                    summary: [t!("check.config.cost_threshold.fix"), change.how].join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: None,
                },
            )
        }
        Case::LegacyCardinalityEstimation => setting_words(
            t!("check.config.legacy_cardinality_estimation.title"),
            t!("check.config.legacy_cardinality_estimation.summary"),
            Fix {
                summary: t!("check.config.legacy_cardinality_estimation.fix"),
                sql: Some(SuggestedSql::from_fragment(frag::DISABLE_LEGACY_CARDINALITY)),
                cost: None,
            },
        ),
        Case::Maxdop { cpus, nodes, per_node, cap, scoped } => {
            let processors = format::count(cpus);
            let fix = if scoped {
                Fix {
                    summary: t!("check.config.maxdop.fix_database"),
                    sql: {
                        let mut sql = AdviceSql::builder();
                        sql.fragment(frag::SCOPED_MAXDOP).number(cap as i64).fragment(frag::SEMICOLON);
                        Some(SuggestedSql::advice(sql.build()))
                    },
                    cost: None,
                }
            } else {
                let change =
                    setting_change(server, "max degree of parallelism", &SettingValue::number(cap as i64), profile);
                Fix {
                    summary: [t!("check.config.maxdop.fix_server"), change.how].join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: None,
                }
            };
            let mut words = setting_words(
                t!("check.config.maxdop.title", count = &processors),
                t!(
                    "check.config.maxdop.summary",
                    count = &processors,
                    nodes = if nodes > 1.0 { "many" } else { "one" },
                    per_node = format::count(per_node.unwrap_or(cpus))
                ),
                fix,
            );
            words.metric_labels.push(t!("check.config.maxdop.metric.processors"));
            words
        }
    }
}

/// Database-scoped configuration came with SQL Server 2016. Azure SQL has it whatever version it reports.
fn has_scoped_configuration(server: &ServerInfo) -> bool {
    server.platform().is_some_and(|platform| platform.is_azure_sql()) || version_at_least(&server.version, [13, 0, 0])
}

/// Whether anything in this database can run in parallel. Nothing can on a single processor, under the database's own
/// MAXDOP of 1, or where that defers (0) to a server MAXDOP of 1. None if the database can have a MAXDOP that wasn't read.
fn runs_in_parallel(base: &SnapshotBase) -> Option<bool> {
    let fields = base.fields();
    if fields.pressure.as_ref().and_then(|pressure| pressure.cpus) == Some(1.0) {
        return Some(false);
    }
    let maxdop = match number(base, "MAXDOP") {
        None if has_scoped_configuration(&fields.server) => return None,
        None | Some(0.0) => number(base, "max degree of parallelism"),
        own => own,
    };
    Some(maxdop != Some(1.0))
}

/// A partial observation can prove a wait. Only qualified measurements on all eligible
/// reads can prove zero, and an empty set of eligible reads cannot establish absence.
struct ReadLocks<'s> {
    waiting: Vec<&'s QueryStat>,
    total_ms: f64,
    longest: Option<(&'s QueryStat, f64)>,
    qualified: bool,
}

impl<'s> ReadLocks<'s> {
    fn observed(scan: &Scan<'s>) -> Self {
        let profile = scan.engine().spec();
        let mut waiting = Vec::new();
        let mut total_ms = 0.0;
        let mut longest = None;
        let mut observed = false;
        let mut qualified = true;
        for (_, query) in scan.application_queries() {
            let is_candidate = |text| row_versioning_candidate(text, query.plan.as_ref(), profile);
            if !query.whole_text().is_some_and(is_candidate) {
                continue;
            }
            observed = true;
            qualified &= query.measured_wait_ms(WaitClass::Lock).is_some();
            let Some(ms) = query.observed_wait_ms(WaitClass::Lock).filter(|ms| *ms > 0.0) else {
                continue;
            };
            waiting.push(query);
            total_ms += ms;
            if longest.is_none_or(|(_, prior)| ms >= prior) {
                longest = Some((query, ms));
            }
        }
        Self { waiting, total_ms, longest, qualified: observed && qualified }
    }
}

#[derive(Clone)]
struct WaitingReads {
    read_count: usize,
    steady: bool,
    when: Option<ReadWindow>,
    stopped: bool,
}

#[derive(Clone)]
enum ReadWindow {
    Interval { from: String, to: String },
    Cadence(Cadence),
}

impl ReadWindow {
    fn words(&self) -> Option<String> {
        match self {
            Self::Interval { from, to } => Some(format::span_when(from, to)),
            Self::Cadence(cadence) => cadence.when(),
        }
    }
}

fn waiting_reads(base: &SnapshotBase, reads: &[&QueryStat]) -> WaitingReads {
    let fields = base.fields();
    let workload = fields.workload.as_ref();
    let steady = reads.iter().any(|q| workload.is_some_and(|w| w.runs_per_day_of(q).is_some()));
    // One stretch for all of them: the earliest first run to the latest last, where every read came in one burst.
    let bursts: Vec<(String, String)> = reads
        .iter()
        .filter_map(|q| match workload?.cadence(q) {
            Cadence::Burst { from, to, days, .. } if days.is_empty() => Some((from, to)),
            _ => None,
        })
        .collect();
    let when = (!reads.is_empty() && !steady && bursts.len() == reads.len())
        .then(|| {
            let at = |s: &String| format::epoch_seconds(s);
            let from =
                bursts.iter().min_by(|a, b| at(&a.0).partial_cmp(&at(&b.0)).unwrap_or(std::cmp::Ordering::Equal))?;
            let to =
                bursts.iter().max_by(|a, b| at(&a.1).partial_cmp(&at(&b.1)).unwrap_or(std::cmp::Ordering::Equal))?;
            let span = at(&to.1)? - at(&from.0)?;
            (span < 86_400.0).then(|| ReadWindow::Interval { from: from.0.clone(), to: to.1.clone() })
        })
        .flatten()
        .or_else(|| match reads {
            [q] if !steady => workload.map(|w| ReadWindow::Cadence(w.cadence(q))),
            _ => None,
        });
    let complete = workload.is_some_and(|workload| complete_workload(workload, &fields.sources));
    let stopped = !reads.is_empty() && reads.iter().all(|q| query_is_history(workload, q, complete));
    let read_count = reads.len();
    WaitingReads { read_count, steady, when, stopped }
}

const MATERIAL_READ_LOCK_MS: f64 = 60_000.0;
const MATERIAL_READ_LOCK_SHARE: f64 = 0.03;
const NEARLY_ALL_READ_LOCK_SHARE: f64 = 0.9;
const MOST_READ_LOCK_SHARE: f64 = 0.5;

#[derive(Clone, Copy)]
enum RcsiEvidence {
    ConfigurationOnly,
    AggregateReadLocks { severity: Severity },
}

#[derive(Clone)]
enum ReadLockConcentration<'s> {
    NearlyAll(&'s QueryStat),
    Most { query: &'s QueryStat, milliseconds: f64 },
    Distributed,
}

/// READ_COMMITTED_SNAPSHOT off, with separate configuration advice and observed lock symptoms.
#[derive(Clone)]
pub struct Rcsi<'s> {
    evidence: RcsiEvidence,
    lock_ms: f64,
    share: f64,
    concentration: ReadLockConcentration<'s>,
    waiting: WaitingReads,
    /// Every captured candidate read has qualified lock measurements; no unrelated query can establish absence.
    read_waits_qualified: bool,
    per_day: Option<f64>,
    snapshot_isolation: bool,
}

fn read_committed_snapshot<'s>(scan: &Scan<'s>) -> Rcsi<'s> {
    let base = scan.base();
    let workload = base.fields().workload.as_ref();
    let ReadLocks { waiting: reads, total_ms: lock_ms, longest, qualified: read_waits_qualified } =
        ReadLocks::observed(scan);
    let share = workload.map(|w| w.share(lock_ms)).unwrap_or(0.0);
    let waiting = waiting_reads(base, &reads);
    let a_day = workload.and_then(|w| rate_per_day_of(w, &reads, lock_ms));
    let real_amount = severity_for_workload_time(workload, a_day, lock_ms, share) >= Severity::Medium;
    // Severity describes the observed symptom; it never establishes the blocking resource or a setting's cure.
    let material =
        lock_ms >= MATERIAL_READ_LOCK_MS && share >= MATERIAL_READ_LOCK_SHARE && real_amount && !waiting.stopped;
    let evidence = if lock_ms > 0.0 {
        RcsiEvidence::AggregateReadLocks { severity: if material { Severity::Medium } else { Severity::Low } }
    } else {
        RcsiEvidence::ConfigurationOnly
    };
    let concentration = match longest {
        Some((query, ms)) if ms >= lock_ms * NEARLY_ALL_READ_LOCK_SHARE => ReadLockConcentration::NearlyAll(query),
        Some((query, ms)) if ms >= lock_ms * MOST_READ_LOCK_SHARE => {
            ReadLockConcentration::Most { query, milliseconds: ms }
        }
        _ => ReadLockConcentration::Distributed,
    };
    let per_day = workload.filter(|_| waiting.steady).and_then(|w| w.per_day_measured(lock_ms));
    Rcsi {
        evidence,
        lock_ms,
        share,
        concentration,
        waiting,
        read_waits_qualified,
        per_day,
        snapshot_isolation: value(base, &["snapshot_isolation_state_desc"])
            .is_some_and(|v| v.eq_ignore_ascii_case("ON")),
    }
}

fn read_committed_snapshot_words(wording: &Wording<'_>, workload: Option<&Workload>, db: &str, r: &Rcsi<'_>) -> Words {
    let window = workload
        .map(Workload::window_phrase)
        .unwrap_or_else(|| t!("check.config.read_committed_snapshot.window.this_scan"));
    let mut summary = vec![t!("check.config.read_committed_snapshot.summary.lead")];
    let (title, fix) = match r.evidence {
        RcsiEvidence::ConfigurationOnly => {
            summary.push(if r.read_waits_qualified {
                t!("check.config.read_committed_snapshot.summary.no_read_waited", window = &window)
            } else {
                t!("check.config.read_committed_snapshot.summary.waits_unknown")
            });
            summary.push(t!("check.config.read_committed_snapshot.summary.matters_more"));
            summary.push(t!("check.config.read_committed_snapshot.summary.most_apps"));
            (
                t!("check.config.read_committed_snapshot.title.advice"),
                Fix {
                    summary: t!("check.config.read_committed_snapshot.fix"),
                    sql: Some(database_option(db, frag::SET_RCSI_NO_WAIT)),
                    cost: Some(if r.snapshot_isolation {
                        t!("check.config.read_committed_snapshot.fix_cost.versions_kept")
                    } else {
                        t!("check.config.read_committed_snapshot.fix_cost.tempdb")
                    }),
                },
            )
        }
        RcsiEvidence::AggregateReadLocks { .. } => {
            let (which, statement, statement_wait) = match &r.concentration {
                ReadLockConcentration::NearlyAll(query) => {
                    ("nearly_all", wording.query_handle_of(query).words(), String::new())
                }
                ReadLockConcentration::Most { query, milliseconds } => {
                    ("most", wording.query_handle_of(query).words(), format::duration(*milliseconds))
                }
                ReadLockConcentration::Distributed => ("none", String::new(), String::new()),
            };
            let when = r.waiting.when.as_ref().and_then(ReadWindow::words);
            let came = match (&when, r.waiting.stopped) {
                (Some(_), true) => "when_stopped",
                (Some(_), false) => "when",
                (None, true) => "stopped",
                (None, false) => "none",
            };
            summary.push(t!(
                "check.config.read_committed_snapshot.summary.observed",
                window = &window,
                duration = format::duration(r.lock_ms),
                share = format::percent(r.share),
                which = which,
                statement = statement,
                statement_wait = statement_wait,
                amount = if r.per_day.is_some() { "per_day" } else { came },
                per_day = r.per_day.map(format::duration).unwrap_or_default(),
                when = when.unwrap_or_default(),
                reads = r.waiting.read_count
            ));
            summary.push(t!("check.config.read_committed_snapshot.summary.cause_unknown"));
            (
                t!("check.config.read_committed_snapshot.title.candidate"),
                Fix { summary: t!("check.config.read_committed_snapshot.fix.investigate"), sql: None, cost: None },
            )
        }
    };
    let mut words = setting_words(title, summary.join(" "), fix);
    if let RcsiEvidence::AggregateReadLocks { .. } = r.evidence {
        words.metric_labels.push(t!("check.config.read_committed_snapshot.metric.reads_waiting"));
        words.verify = vec![t!("check.config.read_committed_snapshot.verify.investigate")];
    }
    words.caveats.push(t!("check.config.read_committed_snapshot.caveat.readers"));
    if r.snapshot_isolation {
        words.caveats.push(t!("check.config.read_committed_snapshot.caveat.snapshot_isolation"));
    }
    words
}

/// The newest compatibility level the server offers. Azure SQL Database and Managed Instance report a product version
/// of 12.0 whatever they run, so their level comes from the service, not the version: 160 on both today.
fn latest_compat(server: &ServerInfo) -> u32 {
    if server.platform().is_some_and(|p| p.is_azure_sql()) {
        return 160;
    }
    let major: u32 = server.version.split('.').next().and_then(|v| v.parse().ok()).unwrap_or(16);
    major.saturating_mul(10).clamp(100, 170)
}

pub enum MssqlConfigCase<'s> {
    QueryStore(query_store::CaptureCase<'s>),
    Setting { case: Case<'s>, workload: Option<&'s Workload>, profile: &'static Profile },
}

pub struct MssqlConfigDiagnosis;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(crate::APPLICABLE_ENGINES),
    ..(*culprit_check_kit::settings::CONFIGURATION).clone()
});

impl Diagnosis for MssqlConfigDiagnosis {
    type Case<'s> = MssqlConfigCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<MssqlConfigCase<'s>>>> {
        let base = scan.base();
        let fields = base.fields();
        let workload = fields.workload.as_ref();
        let state =
            culprit_model::catalog::Setting::named(&fields.settings, crate::query_store::settings::ACTUAL_STATE)
                .map(|setting| setting.value.as_str());
        let capture_cases = scan.config_cases().unwrap_or_default().to_vec();
        let (leading, trailing): (Vec<_>, Vec<_>) = query_store::selected(capture_cases.into_iter(), workload, state)
            .partition(|case| case.is_operation_mode());
        let capture = |case| map_case(query_store::evidence(case), MssqlConfigCase::QueryStore);
        let profile = scan.engine().spec();
        let setting = |case| map_case(evidence(case), |case| MssqlConfigCase::Setting { case, workload, profile });
        Ok(leading
            .into_iter()
            .map(capture)
            .chain(settings(scan).into_iter().map(setting))
            .chain(trailing.into_iter().map(capture))
            .chain(health(base).into_iter().map(setting))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        match case {
            MssqlConfigCase::QueryStore(case) => query_store::verdict(case),
            MssqlConfigCase::Setting { case, .. } => verdict(case),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let db = wording.server().database.as_str();
        match case {
            MssqlConfigCase::QueryStore(case) => query_store::words(case, db),
            MssqlConfigCase::Setting { case, workload, profile } => words(case, wording, *workload, profile, db),
        }
    }
}

culprit_check_kit::diagnose!(MssqlConfigDiagnosis);

#[cfg(test)]
mod tests {
    use crate::catalog::settings::SettingsCatalog;
    use culprit_check_kit::test_support::ScanFixture;
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn a_query_may_use_all_processors_only_where_the_database_is_known_to_have_no_limit() {
        // A server without a limit, and what was read of the database's own.
        let uncapped = |version: &str, processors: f64, database: Option<&str>| {
            let fixture = ScanFixture::healthy()
                .setting("max degree of parallelism", "0")
                .pressure(|pressure| pressure.cpus = Some(processors))
                .with(|fields| fields.server.version = version.into());
            let fixture = database.into_iter().fold(fixture, |fixture, limit| fixture.setting("MAXDOP", limit)).admit();
            health(fixture.base()).iter().any(|case| matches!(case, Case::Maxdop { .. }))
        };
        assert!(!uncapped("16.0.1000.6", 8.0, Some("0")));
        assert!(uncapped("16.0.1000.6", 9.0, Some("0")));
        assert!(!uncapped("16.0.1000.6", 9.0, Some("8")));
        assert!(!uncapped("13.0.0.0", 9.0, None), "its own limit wasn't read");
        assert!(uncapped("12.0.6024.0", 9.0, None), "before SQL Server 2016 there was none");
    }

    /// Whether the maximum is still unset can't be told without the number of processors. Every other setting can.
    #[test]
    fn without_the_processors_only_the_limit_on_them_stays_open() {
        use culprit_check_kit::{evidence::requirements::*, settings::CONFIGURATION};
        use culprit_model::{SourceState, check_evidence::CheckEvidence, engine_access::EngineAccess};
        struct Declared;
        impl EvidenceContribution<SnapshotBase> for Declared {
            fn policy(&self) -> EvidencePolicy {
                crate::analysis_policy::EVIDENCE_POLICY
            }
        }
        use crate::sources::{PERFORMANCE_COUNTERS, PLAN_CACHE_USE, PROCESSOR_TOPOLOGY, SETTINGS, STATISTICS, TABLES};
        let without = |unread: &culprit_model::Source| {
            let needed = [SETTINGS, TABLES, STATISTICS, PROCESSOR_TOPOLOGY, PERFORMANCE_COUNTERS, PLAN_CACHE_USE];
            let fixture = needed.iter().fold(crate::tests::healthy().setting("MAXDOP", "0"), |fixture, source| {
                let state = if source == unread { SourceState::Unavailable } else { SourceState::Collected };
                fixture.source(source.name, state)
            });
            let fixture = fixture.admit();
            let access = EngineAccess::admitted(fixture.scan().engine());
            assess_with(CONFIGURATION.requires, fixture.base(), access, &Declared, Beside::default())
        };
        let CheckEvidence::AllBut { findings, .. } = without(&PROCESSOR_TOPOLOGY) else {
            panic!("the limit can't be judged")
        };
        assert_eq!(findings.iter().map(|finding| finding.as_str()).collect::<Vec<_>>(), ["config:maxdop"]);
        for source in [PERFORMANCE_COUNTERS, PLAN_CACHE_USE] {
            assert!(matches!(without(&source), CheckEvidence::Available), "{}", source.name);
        }
        assert!(matches!(without(&SETTINGS), CheckEvidence::Insufficient(_)));
    }

    fn bad_settings(without: Option<SettingsCatalog>) -> ScanFixture {
        use SettingsCatalog::{Database, Scoped, Server};
        let rows = [
            (Database, "is_read_committed_snapshot_on", "0"),
            (Database, "is_auto_create_stats_on", "0"),
            (Database, "is_auto_update_stats_on", "0"),
            (Database, "compatibility_level", "100"),
            (Scoped, "LEGACY_CARDINALITY_ESTIMATION", "1"),
            (Scoped, "MAXDOP", "0"),
            (Server, "max degree of parallelism", "0"),
            (Server, "cost threshold for parallelism", "5"),
        ];
        let read = rows.into_iter().filter(|(group, ..)| Some(*group) != without);
        let fixture = crate::tests::healthy()
            .pressure(|pressure| pressure.cpus = Some(16.0))
            .with(|fields| fields.server.version = "16.0.1000.6".into());
        read.fold(fixture, |fixture, (group, name, value)| {
            fixture.with(|fields| {
                let scope = if group == Server { "server" } else { "database" };
                let (name, value) = (name.into(), value.into());
                fields.settings.push(culprit_model::catalog::Setting {
                    name,
                    value,
                    default_value: None,
                    scope: scope.into(),
                });
            })
        })
    }

    #[test]
    fn a_group_of_settings_names_every_finding_that_its_rows_decide() {
        use SettingsCatalog::{Database, Scoped, Server};
        let found = |without| {
            let fixture = bad_settings(without).admit();
            let cases = settings(&fixture.scan()).into_iter().chain(health(fixture.base()));
            cases.map(|case| evidence(case).subject_key.to_string()).collect::<BTreeSet<_>>()
        };
        let all = found(None);
        assert_eq!(all.len(), 7, "{all:?}");
        for (group, own) in [
            (Database, subjects::OF_THE_DATABASE),
            (Scoped, subjects::OF_THE_SCOPED_CONFIGURATION),
            (Server, subjects::OF_THE_SERVER),
        ] {
            let own: BTreeSet<_> = own.iter().map(|subject| (*subject).to_owned()).collect();
            assert_eq!(&all - &found(Some(group)), own, "{group:?}");
        }
    }

    /// A database that allows one processor has no parallel plans, whatever the threshold is.
    #[test]
    fn the_cost_threshold_waits_for_a_maxdop_of_the_database_that_nobody_read() {
        let judged = |version: &str, cpus, own: Option<&str>, server: &str| {
            let fixture = crate::tests::healthy()
                .setting("cost threshold for parallelism", "5")
                .setting("max degree of parallelism", server)
                .pressure(|pressure| pressure.cpus = cpus)
                .with(|fields| fields.server.version = version.into());
            let fixture = own.into_iter().fold(fixture, |fixture, own| fixture.setting("MAXDOP", own)).admit();
            let found = settings(&fixture.scan()).iter().any(|case| matches!(case, Case::CostThreshold));
            (runs_in_parallel(fixture.base()), found)
        };
        const SINCE_2016: &str = "16.0.1000.6";
        const BEFORE: &str = "12.0.6024.0";
        for (version, cpus, own, server, parallel) in [
            (SINCE_2016, Some(16.0), None, "0", None),
            (SINCE_2016, Some(16.0), None, "1", None),
            (SINCE_2016, Some(1.0), None, "0", Some(false)),
            (SINCE_2016, None, Some("1"), "0", Some(false)),
            (SINCE_2016, None, Some("0"), "1", Some(false)),
            (SINCE_2016, None, Some("0"), "0", Some(true)),
            (SINCE_2016, None, Some("4"), "1", Some(true)),
            (BEFORE, None, None, "0", Some(true)),
            (BEFORE, None, None, "1", Some(false)),
        ] {
            let expected = (parallel, parallel == Some(true));
            assert_eq!(judged(version, cpus, own, server), expected, "{version} {cpus:?} {own:?} {server}");
        }
    }

    #[test]
    fn a_group_of_settings_that_was_not_read_leaves_the_others_judged() {
        use crate::sources::{DATABASE_SETTINGS, QUERY_STORE_SETTINGS, SCOPED_SETTINGS, SERVER_SETTINGS};
        use culprit_check_kit::{evidence::requirements::*, settings::CONFIGURATION};
        use culprit_model::{SourceState, check_evidence::CheckEvidence, engine_access::EngineAccess};
        struct Declared;
        impl EvidenceContribution<SnapshotBase> for Declared {
            fn policy(&self) -> EvidencePolicy {
                EvidencePolicy { declared: &[], ..crate::analysis_policy::EVIDENCE_POLICY }
            }
        }
        let judged = |requires: &[Requirement<'_>], list, group: Option<&culprit_model::Source>| {
            let fixture = bad_settings(None).source(crate::sources::SETTINGS.name, list);
            let fixture = [DATABASE_SETTINGS, SCOPED_SETTINGS, SERVER_SETTINGS, QUERY_STORE_SETTINGS]
                .iter()
                .fold(fixture, |fixture, source| {
                    let unread = group.is_some_and(|group| group == source);
                    let state = if unread { SourceState::Unavailable } else { SourceState::Collected };
                    fixture.source(source.name, state)
                })
                .admit();
            let access = EngineAccess::admitted(fixture.scan().engine());
            assess_with(requires, fixture.base(), access, &Declared, Beside::default())
        };
        let configuration = CONFIGURATION.requires;
        for (group, open) in [
            (DATABASE_SETTINGS, subjects::OF_THE_DATABASE),
            (SCOPED_SETTINGS, subjects::OF_THE_SCOPED_CONFIGURATION),
            (SERVER_SETTINGS, subjects::OF_THE_SERVER),
            (QUERY_STORE_SETTINGS, subjects::OF_QUERY_STORE),
        ] {
            let evidence = judged(configuration, SourceState::Partial, Some(&group));
            let CheckEvidence::AllBut { findings, .. } = evidence else { panic!("{}: {evidence:?}", group.name) };
            let named: BTreeSet<_> = findings.iter().map(|finding| finding.as_str().to_owned()).collect();
            assert_eq!(named, open.iter().map(|subject| format!("config:{subject}")).collect(), "{}", group.name);
            // What Culprit can show of a query is a scoped configuration.
            let plans = judged(crate::last_actual_plans::DECLARATION.requires, SourceState::Partial, Some(&group));
            let settings_missing =
                matches!(&plans, CheckEvidence::Insufficient(why) if why.text().contains(group.name));
            assert_eq!(settings_missing, group == SCOPED_SETTINGS, "{}: {plans:?}", group.name);
        }
        // Nobody says which part is missing, or nothing was read at all.
        for (list, group) in [(SourceState::Partial, None), (SourceState::Unavailable, Some(&SCOPED_SETTINGS))] {
            assert!(matches!(judged(configuration, list, group), CheckEvidence::Insufficient(_)), "{list:?}");
        }
        // A whole list needs no word about its groups.
        assert!(matches!(
            judged(configuration, SourceState::Collected, Some(&SCOPED_SETTINGS)),
            CheckEvidence::Available
        ));
    }

    #[test]
    fn latest_compat_clamps_major_and_uses_azure_service_level() {
        let mut server = ServerInfo {
            engine: crate::ID,
            product: "SQL Server".into(),
            version: "16.0.4150.1".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "app".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            capabilities: Vec::new(),
            missing: Vec::new(),
        };
        assert_eq!(latest_compat(&server), 160);
        server.version = "17.0.1000.0".into();
        assert_eq!(latest_compat(&server), 170);
        server.version = "20.0.0.0".into();
        assert_eq!(latest_compat(&server), 170);
        server.version = u32::MAX.to_string();
        assert_eq!(latest_compat(&server), 170);
        server.version = "12.0.2000.8".into();
        server.platform = Some(culprit_model::Platform::AzureSqlDatabase);
        assert_eq!(latest_compat(&server), 160);
    }
}
