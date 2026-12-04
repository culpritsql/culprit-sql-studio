//! The `worker-pressure` check: SQL Server sessions waiting for a worker thread (THREADPOOL), or PostgreSQL/MySQL connections close to max_connections.

use super::*;
use crate::evidence::Requirement as Evidence;

pub fn worker_pressure_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("worker-pressure").expect("declared check ID"),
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
    case<'s> = (EngineAccess, WorkerPressure),
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_core::signal_id::CONNECTIONS),
        timed_files: false,
        complete: true
    }],
);

/// The worker-pressure findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn worker_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &WorkerPressureCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Running out of the server's workers (SQL Server) or connections (PostgreSQL, MySQL).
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
pub enum Peak {
    /// Above today's max_connections, in percent of it: the limit was lowered since.
    AboveLimit(f64),
    /// At the limit.
    AtLimit,
}

fn worker_limits(snapshot: &Snapshot, access: EngineAccess) -> Vec<(EngineAccess, WorkerPressure)> {
    let threadpool = crate::checks::mssql::worker_pressure::threadpool_pressure(snapshot, access);
    if !threadpool.is_empty() {
        return threadpool.into_iter().map(|case| (access, case)).collect();
    }
    if access.profile().connection_slot_uses_processes().is_some() {
        let Some(used) = signal(snapshot, culprit_core::signal_id::CONNECTIONS) else { return Vec::new() };
        let peak = signal(snapshot, culprit_core::signal_id::MAX_USED_CONNECTIONS);
        let hit_limit = peak.is_some_and(|v| v >= 100.0);
        if used < 85.0 && !hit_limit {
            return Vec::new();
        }
        return vec![(
            access,
            WorkerPressure::Connections {
                used,
                peak: peak.filter(|_| used < 85.0).map(|p| if p > 100.0 { Peak::AboveLimit(p) } else { Peak::AtLimit }),
                peak_ago: signal(snapshot, culprit_core::signal_id::MAX_USED_CONNECTIONS_AGO),
            },
        )];
    }
    Vec::new()
}

fn worker_pressure_finding(snapshot: &Snapshot, (access, case): (EngineAccess, WorkerPressure)) -> Finding {
    let key = server_key(snapshot);
    match case {
        WorkerPressure::Threadpool { waiting, total, per_hour, history, severity, confidence } => {
            let mut f = finding("worker-pressure", &key, Category::Configuration, subject(SubjectKind::Database, &key));
            let count = format::count(waiting);
            f.title = if waiting > 0.0 {
                t!("check.worker_pressure.title.waiting", n = waiting, count = &count)
            } else {
                t!(
                    "check.worker_pressure.title.waited",
                    time = format::duration(total.unwrap_or(0.0)),
                    since = uptime_phrase(snapshot, access)
                )
            };
            let mut parts = Vec::new();
            if history {
                parts.push(t!(
                    "check.worker_pressure.summary.history",
                    since = uptime_opening(snapshot, access),
                    time = format::duration(total.unwrap_or(0.0)),
                    per_hour = format::duration(per_hour.unwrap_or(0.0))
                ));
            }
            if waiting > 0.0 {
                parts.push(t!("check.worker_pressure.summary.waiting", n = waiting, count = &count));
            }
            parts.push(t!("check.worker_pressure.summary.symptom"));
            f.summary = parts.join(" ");
            f.severity = severity;
            f.impact.score = base_score(f.severity);
            f.impact.set_label(t!("check.worker_pressure.impact.threadpool"));
            f.confidence = confidence;
            if !history {
                f.caveats.push(seen_once());
            }
            if let Some(t) = total.filter(|t| *t > 0.0) {
                f.metrics.push(Metric::said(culprit_core::key!("check.worker_pressure.metric.waited"), t, Unit::Ms));
            }
            if waiting > 0.0 {
                f.metrics.push(Metric::said(
                    culprit_core::key!("check.worker_pressure.metric.waiting"),
                    waiting,
                    Unit::Count,
                ));
            }
            f.fix = Some(Fix { summary: t!("check.worker_pressure.fix.threadpool"), sql: None, cost: None });
            f.verify = vec![t!("check.worker_pressure.verify.threadpool")];
            f
        }
        WorkerPressure::Connections { used, peak, peak_ago } => {
            let mut f = finding(
                "worker-pressure",
                &key,
                Category::Configuration,
                subject(SubjectKind::Setting, "max_connections"),
            );
            let engine = crate::signals::engine_name(snapshot, access);
            let percent = format!("{used:.0}");
            f.title = match peak_ago {
                _ if used >= 85.0 => t!("check.worker_pressure.title.connections", percent = &percent),
                Some(s) => {
                    t!("check.worker_pressure.title.limit_ago", engine = engine, ago = format::duration(s * 1000.0))
                }
                None => t!(
                    "check.worker_pressure.title.limit_since",
                    engine = engine,
                    since = uptime_phrase(snapshot, access)
                ),
            };
            let postgres = access.profile().connection_slot_uses_processes() == Some(true);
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
            f.summary = summary.join(" ");
            // Now is measured; a peak since the start is one moment in the past. The server's capacity is relevant
            // context, but this count does not identify this database as its cause.
            f.severity = Severity::Low;
            f.impact.score = base_score(f.severity);
            f.impact.set_label(t!("check.worker_pressure.impact.connections", percent = &percent));
            f.confidence = Confidence::High;
            f.metrics = vec![Metric::said(
                culprit_core::key!("check.worker_pressure.metric.connections"),
                used / 100.0,
                Unit::Ratio,
            )];
            f.fix = Some(Fix {
                summary: if postgres {
                    t!("check.worker_pressure.fix.postgres")
                } else {
                    t!("check.worker_pressure.fix.mysql")
                },
                sql: None,
                cost: None,
            });
            f.verify = vec![t!("check.worker_pressure.verify.connections")];
            f
        }
    }
}
