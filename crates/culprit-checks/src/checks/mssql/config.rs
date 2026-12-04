//! SQL Server configuration and Query Store health checks.

use std::sync::LazyLock;

use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use culprit_core::{Cadence, Workload};
use culprit_model::Profile;

use crate::checks::config::*;

/// What SQL Server's settings establish, one finding each.
#[derive(Clone)]
pub enum Case<'s> {
    QueryStore(query_store::CaptureCase<'s>),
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

pub(super) fn decide<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Vec<Case<'s>> {
    let (leading, trailing): (Vec<_>, Vec<_>) =
        query_store::cases(snapshot).into_iter().partition(|case| case.is_operation_mode());
    let mut out = leading.into_iter().map(Case::QueryStore).collect::<Vec<_>>();
    out.extend(settings(snapshot, access, plans));
    out.extend(trailing.into_iter().map(Case::QueryStore));
    out.extend(health(snapshot));
    out
}

fn settings<'s>(snapshot: &'s Snapshot, access: EngineAccess, plans: culprit_core::CheckPlans<'_>) -> Vec<Case<'s>> {
    let mut out = Vec::new();
    if read_committed_snapshot_off(snapshot, access.id()) {
        out.push(Case::ReadCommittedSnapshot(read_committed_snapshot(snapshot, access, plans)));
    }

    for (name, create) in [("is_auto_create_stats_on", true), ("is_auto_update_stats_on", false)] {
        if value(snapshot, &[name]).is_some_and(|v| !is_on(v)) {
            out.push(Case::AutoStatistics { create });
        }
    }

    if let Some(level) = value(snapshot, &["compatibility_level"]).and_then(|v| v.parse::<u32>().ok()) {
        let latest = latest_compat(&snapshot.server);
        if level + 20 <= latest {
            let cloud =
                snapshot.server.cloud.as_deref().filter(|_| snapshot.server.platform().is_some_and(|p| p.is_azure()));
            out.push(Case::CompatibilityLevel { level, latest, cloud });
        }
    }

    // Read where the server's options can be read (not Azure SQL Database). The threshold decides which plans go
    // parallel, so where nothing can (MAXDOP 1, one processor) it changes nothing.
    let ctfp = value(snapshot, &["cost threshold for parallelism"]).and_then(|v| v.parse::<f64>().ok());
    if ctfp.is_some_and(|v| v <= 5.0) && !serial_only(snapshot) {
        out.push(Case::CostThreshold);
    }
    out
}

fn health(snapshot: &Snapshot) -> Vec<Case<'_>> {
    let mut out = Vec::new();
    if value(snapshot, &["LEGACY_CARDINALITY_ESTIMATION"]).is_some_and(is_on) {
        out.push(Case::LegacyCardinalityEstimation);
    }

    // MAXDOP 0 lets a query use every processor. Up to 8 per NUMA node that is what Microsoft recommends anyway, so it
    // matters only on a bigger server, which the scan has to know.
    let server_maxdop = number(snapshot, "max degree of parallelism");
    let db_maxdop = number(snapshot, "MAXDOP");
    let cpus = snapshot.pressure.as_ref().and_then(|p| p.cpus);
    let nodes = snapshot.pressure.as_ref().and_then(|p| p.numa_nodes).unwrap_or(1.0).max(1.0);
    let per_node = cpus.map(|c| (c / nodes).floor());
    if server_maxdop == Some(0.0)
        && db_maxdop.is_none_or(|v| v == 0.0)
        && let Some(cpus) = cpus.filter(|c| *c > 8.0)
    {
        out.push(Case::Maxdop {
            cpus,
            nodes,
            per_node,
            cap: per_node.unwrap_or(8.0).clamp(1.0, 8.0),
            // Database-scoped configuration came with SQL Server 2016 (Azure SQL has it whatever version it reports);
            // before that the cap is the server's.
            scoped: snapshot.server.platform().is_some_and(|p| p.is_azure_sql())
                || culprit_core::version_at_least(&snapshot.server.version, [13, 0, 0]),
        });
    }
    out
}

pub(crate) fn render(snapshot: &Snapshot, case: Case<'_>, access: EngineAccess) -> Finding {
    let words = words(
        &case,
        &snapshot.server,
        snapshot.workload.as_ref(),
        access.profile(),
        &access.profile().dialect().quote(&snapshot.server.database),
    );
    let verdict = verdict(&case);
    kit::legacy("config", evidence(case), verdict, words)
}

fn verdict(case: &Case<'_>) -> Verdict {
    let (severity, confidence) = match *case {
        Case::QueryStore(ref case) => return query_store::verdict(case),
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
        Case::QueryStore(case) => return kit::map_case(query_store::evidence(case), Case::QueryStore),
        Case::AutoStatistics { create: true } => ("auto_create_statistics", None),
        Case::AutoStatistics { create: false } => ("auto_update_statistics", None),
        Case::CompatibilityLevel { level, .. } => (
            "compatibility-level",
            Some(kit::text(culprit_core::key!("check.config.compatibility_level.metric.current"), level.to_string())),
        ),
        Case::CostThreshold => ("cost-threshold-for-parallelism", None),
        Case::LegacyCardinalityEstimation => ("legacy-cardinality-estimation", None),
        Case::Maxdop { cpus, .. } => (
            "maxdop",
            Some(kit::numeric(culprit_core::key!("check.config.maxdop.metric.processors"), cpus, Unit::Count)),
        ),
        Case::ReadCommittedSnapshot(ref case) => (
            "read-committed-snapshot",
            matches!(case.evidence, RcsiEvidence::AggregateReadLocks { .. }).then(|| {
                kit::numeric(
                    culprit_core::key!("check.config.read_committed_snapshot.metric.reads_waiting"),
                    case.lock_ms,
                    Unit::Ms,
                )
            }),
        ),
    };
    let mut decision = kit::setting_decision(case, key, severity);
    decision.evidence.metrics.extend(metric);
    decision
}

fn words(case: &Case<'_>, server: &ServerInfo, workload: Option<&Workload>, profile: &Profile, db: &str) -> Words {
    match *case {
        Case::QueryStore(ref case) => query_store::words(case, db),
        Case::ReadCommittedSnapshot(ref rcsi) => read_committed_snapshot_words(workload, db, rcsi),
        Case::AutoStatistics { create } => {
            // Some products require statistics they create themselves: SharePoint's content databases run with
            // AUTO_CREATE_STATISTICS off by design.
            let label = if create { "AUTO_CREATE_STATISTICS" } else { "AUTO_UPDATE_STATISTICS" };
            let mut words = kit::setting_words(
                t!("check.config.auto_statistics.title", setting = label),
                t!("check.config.auto_statistics.summary"),
                Fix {
                    summary: t!("check.config.auto_statistics.fix"),
                    sql: Some(format!("ALTER DATABASE {db} SET {label} ON;")),
                    cost: None,
                },
            );
            if create {
                words.caveats.push(t!("check.config.auto_statistics.caveat.vendor"));
            }
            words
        }
        Case::CompatibilityLevel { level, latest, cloud } => {
            let (level, latest) = (level.to_string(), latest.to_string());
            let mut words = kit::setting_words(
                t!("check.config.compatibility_level.title", level = &level),
                match cloud {
                    Some(cloud) => t!(
                        "check.config.compatibility_level.summary_service",
                        service = cloud,
                        latest = &latest,
                        level = &level
                    ),
                    None => t!("check.config.compatibility_level.summary", latest = &latest, level = &level),
                },
                Fix {
                    summary: t!("check.config.compatibility_level.fix"),
                    sql: Some(format!("ALTER DATABASE {db} SET COMPATIBILITY_LEVEL = {latest};")),
                    cost: None,
                },
            );
            words.metric_labels.push(t!("check.config.compatibility_level.metric.current"));
            words
        }
        Case::CostThreshold => {
            let change = server_option_in(server, "cost threshold for parallelism", "50", profile);
            kit::setting_words(
                t!("check.config.cost_threshold.title"),
                t!("check.config.cost_threshold.summary"),
                Fix {
                    summary: [t!("check.config.cost_threshold.fix"), change.how].join(" "),
                    sql: change.sql,
                    cost: None,
                },
            )
        }
        Case::LegacyCardinalityEstimation => kit::setting_words(
            t!("check.config.legacy_cardinality_estimation.title"),
            t!("check.config.legacy_cardinality_estimation.summary"),
            Fix {
                summary: t!("check.config.legacy_cardinality_estimation.fix"),
                sql: Some("ALTER DATABASE SCOPED CONFIGURATION SET LEGACY_CARDINALITY_ESTIMATION = OFF;".into()),
                cost: None,
            },
        ),
        Case::Maxdop { cpus, nodes, per_node, cap, scoped } => {
            let processors = format::count(cpus);
            let fix = if scoped {
                Fix {
                    summary: t!("check.config.maxdop.fix_database"),
                    sql: Some(format!("ALTER DATABASE SCOPED CONFIGURATION SET MAXDOP = {cap:.0};")),
                    cost: None,
                }
            } else {
                let change = setting_change_in(server, "max degree of parallelism", &format!("{cap:.0}"), profile);
                Fix {
                    summary: [t!("check.config.maxdop.fix_server"), change.how].join(" "),
                    sql: change.sql,
                    cost: None,
                }
            };
            let mut words = kit::setting_words(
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

/// Whether nothing in this database can run in parallel: its own MAXDOP is 1, or it defers (0) to a server MAXDOP of
/// 1, or the server has a single processor.
fn serial_only(snapshot: &Snapshot) -> bool {
    let db_maxdop = number(snapshot, "MAXDOP");
    let server_maxdop = number(snapshot, "max degree of parallelism");
    let cpus = snapshot.pressure.as_ref().and_then(|p| p.cpus);
    db_maxdop == Some(1.0) || (db_maxdop.is_none_or(|d| d == 0.0) && server_maxdop == Some(1.0)) || cpus == Some(1.0)
}

/// Whether READ_COMMITTED_SNAPSHOT is known to be off for this database (SQL Server): reads under read committed then
/// wait for the locks writes hold on their rows.
pub(crate) fn read_committed_snapshot_off(snapshot: &Snapshot, engine: culprit_core::EngineId) -> bool {
    engine == culprit_core::engine_ids::MSSQL
        && value(snapshot, &["is_read_committed_snapshot_on"]).is_some_and(|v| !is_on(v))
}

/// SQL shape identifies a candidate only. Aggregate lock waits establish neither the lock resource/mode nor the
/// session isolation, so they cannot establish that row versioning would remove the wait.
pub(crate) fn row_versioning_candidate(
    q: &culprit_core::QueryStat,
    plans: Option<culprit_core::CheckPlans<'_>>,
) -> bool {
    matches!(statement_handle_of(&q.text), Handle::Read(_))
        && crate::queries::kind_of_with_plan(q, check_query_plan(q, plans).map(|p| p.wire()))
            != crate::queries::StatementKind::Locking
}

/// Observed lock waiting on candidate read statements; its cause and the effect of changing isolation remain unknown.
fn observed_read_locks<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> (f64, Option<(&'s culprit_core::QueryStat, f64)>) {
    let waited: Vec<(&culprit_core::QueryStat, f64)> = app_queries_in(snapshot, access)
        .filter(|q| row_versioning_candidate(q, Some(plans)))
        .filter_map(|q| {
            let ms = q.observed_wait_ms(culprit_core::telemetry::WaitClass::Lock).filter(|ms| *ms > 0.0)?;
            Some((q, ms))
        })
        .collect();
    let lock_ms: f64 = waited.iter().map(|(_, ms)| ms).sum();
    let longest = waited.into_iter().max_by(|a, b| a.1.total_cmp(&b.1));
    (lock_ms, longest)
}

/// The reads that waited on locks (see [`observed_read_locks`]), as their runs came: whether any ran steadily enough for a
/// rate a day, when they ran where they came in bursts ("on Oct 11, 13:56–14:19 UTC", for one read or several in one
/// stretch, as the workload words it), and whether all of them stopped running (history: their waits are behind them).
#[derive(Clone)]
struct WaitingReads<'a> {
    reads: Vec<&'a culprit_core::QueryStat>,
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
            Self::Interval { from, to } => Some(culprit_core::span_when(from, to)),
            Self::Cadence(cadence) => cadence.when(),
        }
    }
}

fn waiting_reads<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> WaitingReads<'s> {
    let reads: Vec<&culprit_core::QueryStat> = app_queries_in(snapshot, access)
        .filter(|q| row_versioning_candidate(q, Some(plans)))
        .filter(|q| q.observed_wait_ms(culprit_core::telemetry::WaitClass::Lock).is_some_and(|ms| ms > 0.0))
        .collect();
    let w = snapshot.workload.as_ref();
    let steady = reads.iter().any(|q| w.is_some_and(|w| w.runs_per_day_of(q).is_some()));
    // One stretch for all of them: the earliest first run to the latest last, where every read came in one burst.
    let bursts: Vec<(String, String)> = reads
        .iter()
        .filter_map(|q| match w?.cadence(q) {
            culprit_core::Cadence::Burst { from, to, days, .. } if days.is_empty() => Some((from, to)),
            _ => None,
        })
        .collect();
    let when = (!reads.is_empty() && !steady && bursts.len() == reads.len())
        .then(|| {
            let at = |s: &String| crate::support::parse_epoch_seconds(s);
            let from =
                bursts.iter().min_by(|a, b| at(&a.0).partial_cmp(&at(&b.0)).unwrap_or(std::cmp::Ordering::Equal))?;
            let to =
                bursts.iter().max_by(|a, b| at(&a.1).partial_cmp(&at(&b.1)).unwrap_or(std::cmp::Ordering::Equal))?;
            let span = at(&to.1)? - at(&from.0)?;
            (span < 86_400.0).then(|| ReadWindow::Interval { from: from.0.clone(), to: to.1.clone() })
        })
        .flatten()
        .or_else(|| match reads.as_slice() {
            [q] if !steady => w.map(|w| ReadWindow::Cadence(w.cadence(q))),
            _ => None,
        });
    let stopped = !reads.is_empty() && reads.iter().all(|q| crate::query_is_history(snapshot, q));
    WaitingReads { reads, steady, when, stopped }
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

#[derive(Clone, Copy)]
enum ReadLockConcentration<'s> {
    NearlyAll(&'s culprit_core::QueryStat),
    Most { query: &'s culprit_core::QueryStat, milliseconds: f64 },
    Distributed,
}

/// READ_COMMITTED_SNAPSHOT off, with separate configuration advice and observed lock symptoms.
#[derive(Clone)]
pub struct Rcsi<'s> {
    evidence: RcsiEvidence,
    lock_ms: f64,
    share: f64,
    concentration: ReadLockConcentration<'s>,
    waiting: WaitingReads<'s>,
    /// Every captured candidate read has qualified lock measurements; no unrelated query can establish absence.
    read_waits_qualified: bool,
    per_day: Option<f64>,
    snapshot_isolation: bool,
}

fn read_committed_snapshot<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Rcsi<'s> {
    let (lock_ms, longest) = observed_read_locks(snapshot, access, plans);
    let share = snapshot.workload.as_ref().map(|w| w.share(lock_ms)).unwrap_or(0.0);
    let waiting = waiting_reads(snapshot, access, plans);
    let real_amount = severity_for_time_of(snapshot, &waiting.reads, lock_ms, share) >= Severity::Medium;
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
    let per_day = snapshot.workload.as_ref().filter(|_| waiting.steady).and_then(|w| w.per_day_measured(lock_ms));
    let mut reads = app_queries_in(snapshot, access).filter(|q| row_versioning_candidate(q, Some(plans)));
    let lock_measured =
        |q: &culprit_core::QueryStat| q.measured_wait_ms(culprit_core::telemetry::WaitClass::Lock).is_some();
    let read_waits_qualified = reads.next().is_some_and(|first| lock_measured(first) && reads.all(lock_measured));
    Rcsi {
        evidence,
        lock_ms,
        share,
        concentration,
        waiting,
        read_waits_qualified,
        per_day,
        snapshot_isolation: value(snapshot, &["snapshot_isolation_state_desc"])
            .is_some_and(|v| v.eq_ignore_ascii_case("ON")),
    }
}

fn read_committed_snapshot_words(workload: Option<&Workload>, db: &str, r: &Rcsi<'_>) -> Words {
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
                    sql: Some(format!("ALTER DATABASE {db} SET READ_COMMITTED_SNAPSHOT ON WITH NO_WAIT;")),
                    cost: Some(if r.snapshot_isolation {
                        t!("check.config.read_committed_snapshot.fix_cost.versions_kept")
                    } else {
                        t!("check.config.read_committed_snapshot.fix_cost.tempdb")
                    }),
                },
            )
        }
        RcsiEvidence::AggregateReadLocks { .. } => {
            let (which, statement, statement_wait) = match r.concentration {
                ReadLockConcentration::NearlyAll(query) => ("nearly_all", query_handle(query), String::new()),
                ReadLockConcentration::Most { query, milliseconds } => {
                    ("most", query_handle(query), format::duration(milliseconds))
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
                reads = r.waiting.reads.len()
            ));
            summary.push(t!("check.config.read_committed_snapshot.summary.cause_unknown"));
            (
                t!("check.config.read_committed_snapshot.title.candidate"),
                Fix { summary: t!("check.config.read_committed_snapshot.fix.investigate"), sql: None, cost: None },
            )
        }
    };
    let mut words = kit::setting_words(title, summary.join(" "), fix);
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
    (major * 10).clamp(100, 170)
}

/// The findings this file makes of `snapshot`.
#[cfg(test)]
pub(crate) fn check(snapshot: &Snapshot) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let access = culprit_core::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    decide(snapshot, access, culprit_core::CheckEngines::Admitted(&roster).plans())
        .into_iter()
        .map(|case| render(snapshot, case, access))
        .collect()
}

pub enum MssqlConfigCase<'a, 's> {
    QueryStore(query_store::CaptureCase<'s>),
    Setting { case: Case<'a>, workload: Option<&'s Workload>, profile: &'static Profile },
}

struct SettingsCases<'a> {
    configuration: Vec<Case<'a>>,
    health: Vec<Case<'a>>,
}

pub struct MssqlConfigDiagnosis<'a>(kit::Bound<SettingsCases<'a>>);

impl<'a> MssqlConfigDiagnosis<'a> {
    pub fn from_snapshot(
        snapshot: &'a Snapshot,
        access: EngineAccess,
        plans: culprit_core::CheckPlans<'_>,
    ) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_core::engine_ids::MSSQL)?;
        kit::Bound::from_snapshot(
            snapshot,
            SettingsCases { configuration: settings(snapshot, access, plans), health: health(snapshot) },
        )
        .map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("config", Category::Configuration, kit::MSSQL);
    declaration.requires = &[Requirement::Source(culprit_core::source_id::SETTINGS)];
    declaration
});

impl<'a> Diagnosis for MssqlConfigDiagnosis<'a> {
    type Case<'s> = MssqlConfigCase<'a, 's>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<MssqlConfigCase<'a, 's>>>> {
        let fields = scan.base().fields();
        let workload = fields.workload.as_ref();
        let state = culprit_model::catalog::Setting::named(
            &fields.settings,
            culprit_mssql::agent_jobs::query_store::ACTUAL_STATE,
        )
        .map(|setting| setting.value.as_str());
        let (leading, trailing): (Vec<_>, Vec<_>) =
            query_store::selected(scan.config_cases().unwrap_or_default().iter().cloned(), workload, state)
                .partition(|case| case.is_operation_mode());
        // The lifetime of the retained setting cases is independent of the portable scan.
        let cases = self.0.read(scan)?;
        let capture = |case| kit::map_case(query_store::evidence(case), MssqlConfigCase::QueryStore);
        let settings = |case| {
            kit::map_case(evidence(case), |case| MssqlConfigCase::Setting {
                case,
                workload,
                profile: scan.engine().spec(),
            })
        };
        Ok(leading
            .into_iter()
            .map(capture)
            .chain(cases.configuration.iter().cloned().map(settings))
            .chain(trailing.into_iter().map(capture))
            .chain(cases.health.iter().cloned().map(settings))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        match case {
            MssqlConfigCase::QueryStore(case) => query_store::verdict(case),
            MssqlConfigCase::Setting { case, .. } => verdict(case),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let db = wording.quote_identifier(&wording.server().database);
        match case {
            MssqlConfigCase::QueryStore(case) => query_store::words(case, &db),
            MssqlConfigCase::Setting { case, workload, profile } => {
                words(case, wording.server(), *workload, profile, &db)
            }
        }
    }
}

culprit_check_kit::diagnose!(MssqlConfigDiagnosis<'_>);
