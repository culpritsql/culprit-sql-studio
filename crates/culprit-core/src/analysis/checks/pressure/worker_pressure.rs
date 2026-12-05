//! The `worker-pressure` check: SQL Server sessions waiting for a worker thread (THREADPOOL), or PostgreSQL/MySQL connections close to max_connections.

use super::kit::ScanEvidence;
use super::*;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, GradedSignal, Scan, Verdict, Wording,
    Words, evidence::Requirement,
};
use culprit_model::{
    CheckId, Engine, EngineRefusal, MetricKey, Result, ServerInfo, finding::Actionability,
    resources::Pressure as PortablePressure,
};
use std::sync::LazyLock;

const ID: &str = "worker-pressure";
const CONNECTIONS_METRIC: &str = crate::key!("check.worker_pressure.metric.connections");
const WAITED_METRIC: &str = crate::key!("check.worker_pressure.metric.waited");
const WAITING_METRIC: &str = crate::key!("check.worker_pressure.metric.waiting");

pub(super) static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Configuration);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().operational_signals);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|pressure| pressure.signal(crate::signal_id::CONNECTIONS))
            .is_some()
    })];
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(crate::signal_id::THREADPOOL_WAITING).expect("a valid signal key") });
    declaration
});

pub fn worker_pressure_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.worker_pressure.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.worker_pressure.info.description"),
    }
}

check!(
    WorkerPressureCheck: worker_pressure_info, select = roster,
    decide = worker_limits, policy = admitted,
    render = worker_pressure_finding,
    case<'s> = WorkerCase<'s>,
    evidence = &[Evidence::Pressure {
        signal: Some(crate::signal_id::CONNECTIONS),
        timed_files: false,
        complete: true
    }],
);

/// The worker-pressure findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn worker_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::Check::run_in(
            &WorkerPressureCheck,
            snapshot,
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Running out of the server's workers (SQL Server) or connections (PostgreSQL, MySQL).
#[derive(Clone, Copy)]
pub enum WorkerPressure {
    /// Requests waiting for a worker thread (THREADPOOL): queueing when the scan ran, or on record since the start.
    Threadpool {
        /// Requests in this database waiting for a worker when the scan ran.
        waiting: f64,
        /// Time waited since the start, and on average an hour.
        total: Option<f64>,
        per_hour: Option<f64>,
        /// The waits since the start are this database's to grade: an hour of counters, ten seconds an hour or more.
        history: bool,
        severity: Severity,
        confidence: Confidence,
    },
    /// The whole server's connections near max_connections now, or at it once since the start.
    Connections {
        /// Connections in use, in percent of max_connections.
        used: f64,
        peak: Option<Peak>,
        /// Seconds since the busiest moment, when the server keeps it.
        peak_ago: Option<f64>,
    },
}

/// The busiest moment since the start, said when connections aren't near the limit now.
#[derive(Clone, Copy)]
pub enum Peak {
    /// Above today's max_connections, in percent of it: the limit was lowered since.
    AboveLimit(f64),
    /// At the limit.
    AtLimit,
}

pub struct WorkerCase<'s> {
    case: WorkerPressure,
    uptime_hours: Option<f64>,
    server: &'s ServerInfo,
    engine: Engine,
}

pub(crate) struct WorkerPressureDiagnosis<'s> {
    pub threadpool: Option<&'s ScanEvidence<Vec<WorkerPressure>>>,
}

impl Diagnosis for WorkerPressureDiagnosis<'_> {
    type Case<'s> = WorkerCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let threadpool = self.threadpool.map(|input| input.open(scan)).transpose()?.map_or(&[][..], Vec::as_slice);
        if threadpool.iter().any(|case| !matches!(case, WorkerPressure::Threadpool { .. })) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(cases(scan.server(), scan.engine(), scan.base().fields().pressure.as_ref(), threadpool.to_vec())
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, wording.server())
    }
}

culprit_check_kit::diagnose!(WorkerPressureDiagnosis<'_>);

pub(crate) fn worker_queue(snapshot: &Snapshot, access: EngineAccess) -> Vec<WorkerPressure> {
    let owner = access.resolved().expect("check access is admitted");
    crate::native_spec(owner)
        .worker_queue(snapshot, access)
        .into_iter()
        .map(|queue| WorkerPressure::Threadpool {
            waiting: queue.waiting,
            total: queue.total,
            per_hour: queue.per_hour,
            history: queue.history,
            severity: queue.severity,
            confidence: queue.confidence,
        })
        .collect()
}

fn worker_limits(snapshot: &Snapshot, access: EngineAccess) -> Vec<WorkerCase<'_>> {
    let threadpool = worker_queue(snapshot, access);
    cases(
        &snapshot.server,
        access.resolved().expect("check access is admitted"),
        snapshot.pressure.as_ref().map(|pressure| &pressure.base),
        threadpool,
    )
}

fn cases<'s>(
    server: &'s ServerInfo,
    engine: Engine,
    pressure: Option<&PortablePressure>,
    mut threadpool: Vec<WorkerPressure>,
) -> Vec<WorkerCase<'s>> {
    let signal = |key| pressure?.signal(key).map(|signal| signal.value);
    if threadpool.is_empty()
        && engine.spec().connection_slot_uses_processes().is_some()
        && let Some(used) = signal(crate::signal_id::CONNECTIONS)
    {
        let peak = signal(crate::signal_id::MAX_USED_CONNECTIONS);
        let hit_limit = peak.is_some_and(|value| value >= 100.0);
        if !(used < 85.0 && !hit_limit) {
            threadpool.push(WorkerPressure::Connections {
                used,
                peak: peak
                    .filter(|_| used < 85.0)
                    .map(|value| if value > 100.0 { Peak::AboveLimit(value) } else { Peak::AtLimit }),
                peak_ago: signal(crate::signal_id::MAX_USED_CONNECTIONS_AGO),
            });
        }
    }
    let uptime_hours = pressure.and_then(|pressure| pressure.uptime_hours);
    threadpool.into_iter().map(|case| WorkerCase { case, uptime_hours, server, engine }).collect()
}

fn verdict(input: &WorkerCase<'_>) -> Verdict {
    let (severity, confidence) = match input.case {
        WorkerPressure::Threadpool { severity, confidence, .. } => (severity, confidence),
        WorkerPressure::Connections { .. } => (Severity::Low, Confidence::High),
    };
    Verdict {
        severity,
        confidence,
        category: Category::Configuration,
        actionability: Actionability::OptionalImprovement,
    }
}

fn metrics(case: &WorkerPressure) -> impl Iterator<Item = (&'static str, f64, Unit)> {
    let slots = match *case {
        WorkerPressure::Threadpool { waiting, total, .. } => [
            total.filter(|total| *total > 0.0).map(|total| (WAITED_METRIC, total, Unit::Ms)),
            (waiting > 0.0).then_some((WAITING_METRIC, waiting, Unit::Count)),
        ],
        WorkerPressure::Connections { used, .. } => [Some((CONNECTIONS_METRIC, used / 100.0, Unit::Ratio)), None],
    };
    slots.into_iter().flatten()
}

fn decision(case: WorkerCase<'_>) -> Decision<WorkerCase<'_>> {
    let subject = match case.case {
        WorkerPressure::Threadpool { .. } => subject(SubjectKind::Database, "server"),
        WorkerPressure::Connections { .. } => subject(SubjectKind::Setting, "max_connections"),
    };
    Decision {
        subject_key: "server".to_owned(),
        subject,
        evidence: CheckEvidence {
            metrics: metrics(&case.case).map(|(key, value, unit)| kit::number(key, value, unit)).collect(),
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(input: &WorkerCase<'_>, server: &ServerInfo) -> Words {
    let profile = input.engine.spec();
    let engine = profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label);
    let mut words = Words {
        metric_labels: metrics(&input.case).map(|(key, _, _)| crate::i18n::t(key, &[])).collect(),
        ..Default::default()
    };
    match input.case {
        WorkerPressure::Threadpool { waiting, total, per_hour, history, .. } => {
            let count = format::count(waiting);
            words.title = if waiting > 0.0 {
                t!("check.worker_pressure.title.waiting", n = waiting, count = &count)
            } else {
                t!(
                    "check.worker_pressure.title.waited",
                    time = format::duration(total.unwrap_or(0.0)),
                    since = uptime_words(input.uptime_hours, engine, false)
                )
            };
            let mut parts = Vec::new();
            if history {
                parts.push(t!(
                    "check.worker_pressure.summary.history",
                    since = uptime_words(input.uptime_hours, engine, true),
                    time = format::duration(total.unwrap_or(0.0)),
                    per_hour = format::duration(per_hour.unwrap_or(0.0))
                ));
            }
            if waiting > 0.0 {
                parts.push(t!("check.worker_pressure.summary.waiting", n = waiting, count = &count));
            }
            parts.push(t!("check.worker_pressure.summary.symptom"));
            words.summary = parts.join(" ");
            words.impact_label = t!("check.worker_pressure.impact.threadpool");
            if !history {
                words.caveats.push(seen_once());
            }
            words.fix = Some(Fix { summary: t!("check.worker_pressure.fix.threadpool"), sql: None, cost: None });
            words.verify = vec![t!("check.worker_pressure.verify.threadpool")];
        }
        WorkerPressure::Connections { used, peak, peak_ago } => {
            let percent = format!("{used:.0}");
            words.title = match peak_ago {
                _ if used >= 85.0 => t!("check.worker_pressure.title.connections", percent = &percent),
                Some(s) => {
                    t!("check.worker_pressure.title.limit_ago", engine = engine, ago = format::duration(s * 1000.0))
                }
                None => t!(
                    "check.worker_pressure.title.limit_since",
                    engine = engine,
                    since = uptime_words(input.uptime_hours, engine, false)
                ),
            };
            let postgres = profile.connection_slot_uses_processes() == Some(true);
            let mut summary = vec![t!("check.worker_pressure.summary.connections")];
            match peak {
                Some(Peak::AboveLimit(p)) => {
                    summary.push(t!("check.worker_pressure.summary.lowered", percent = format!("{p:.0}")))
                }
                Some(Peak::AtLimit) => {
                    summary.push(t!("check.worker_pressure.summary.busiest", engine = engine, percent = &percent))
                }
                None => {}
            }
            summary.push(if postgres {
                t!("check.worker_pressure.summary.idle_postgres")
            } else {
                t!("check.worker_pressure.summary.idle_mysql")
            });
            summary.push(t!("check.worker_pressure.summary.fewer"));
            words.summary = summary.join(" ");
            words.impact_label = t!("check.worker_pressure.impact.connections", percent = &percent);
            words.fix = Some(Fix {
                summary: if postgres {
                    t!("check.worker_pressure.fix.postgres")
                } else {
                    t!("check.worker_pressure.fix.mysql")
                },
                sql: None,
                cost: None,
            });
            words.verify = vec![t!("check.worker_pressure.verify.connections")];
        }
    }
    words
}

fn worker_pressure_finding(_: &Snapshot, case: WorkerCase<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case, case.server);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}
