//! The `row-lock-waits` check: InnoDB row-lock waits add up to real time (a minute an hour or more across the server), from long transactions or updates that scan instead of using an index.

use std::sync::LazyLock;

use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use culprit_model::waits::WaitClass;

use crate::checks::config::kit;
use crate::checks::pressure::*;
use crate::evidence::Requirement as Evidence;

pub fn row_lock_waits_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.row_lock_waits.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.row_lock_waits.info.description"),
    }
}

check!(
    RowLockWaitsCheck: row_lock_waits_info,
    decide = row_lock_time, policy = admitted,
    render = row_lock_waits_finding,
    case<'s> = RowLockWaits<'s>,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_core::signal_id::ROW_LOCK_AVG),
        timed_files: false,
        complete: true
    }],
);

/// The row-lock-waits findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn row_lock_waits(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &RowLockWaitsCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// The server's row-lock waits since it started, a minute an hour or more, and what of them this database shows.
pub struct RowLockWaits<'s> {
    product_name: &'static str,
    uptime_hours: Option<f64>,
    /// Waits since the start.
    count: f64,
    /// Their time since the start, and on average.
    total_ms: f64,
    avg_ms: f64,
    per_hour_ms: f64,
    /// That time against this database's statement time an hour.
    share: Option<f64>,
    /// This database's statement that waited longest on locks, and how long.
    top: Option<(&'s QueryStat, f64)>,
    /// That statement spends most of its time waiting on locks: it is where they show, named with the finding.
    named: Option<&'s QueryStat>,
    severity: Severity,
}

fn row_lock_time(snapshot: &Snapshot, access: EngineAccess) -> Vec<RowLockWaits<'_>> {
    row_lock_cases(row_lock_input(snapshot, access))
}

#[derive(Clone, Copy)]
struct RowLockInput<'s> {
    product_name: &'static str,
    uptime_hours: Option<f64>,
    avg_ms: f64,
    hours: f64,
    waits: f64,
    waits_per_hour: bool,
    total_ms: f64,
    statement_ms_per_hour: Option<f64>,
    top: Option<(&'s QueryStat, f64)>,
}

fn row_lock_input(snapshot: &Snapshot, access: EngineAccess) -> Option<RowLockInput<'_>> {
    let avg_ms = signal(snapshot, culprit_core::signal_id::ROW_LOCK_AVG)?;
    let hours = counter_hours(snapshot)?;
    let pressure = pressure(snapshot)?;
    let waits = pressure.signal(culprit_core::signal_id::ROW_LOCK_WAITS)?;
    let total_ms = signal(snapshot, culprit_core::signal_id::ROW_LOCK_TIME)?;
    if total_ms / hours < MINUTE_MS {
        return None;
    }
    // Against this database's statement time an hour (the server's waits include every database's).
    let statement_ms_per_hour = snapshot.workload.as_ref().and_then(|workload| {
        let duration = workload.measurement_hours()?;
        (duration >= culprit_core::RATE_MIN_HOURS && workload.total_time_ms > 0.0)
            .then(|| workload.total_time_ms / duration)
    });
    // InnoDB reads a plain SELECT from a snapshot, taking no row locks (except under SERIALIZABLE, which makes it a
    // locking read): its lock time is table and metadata locks, never these waits.
    let serializable = ["transaction_isolation", "tx_isolation"]
        .iter()
        .any(|n| snapshot.setting(n).is_some_and(|s| s.value.to_ascii_uppercase().contains("SERIALIZABLE")));
    let owner = access.resolved();
    let takes_row_locks = |q: &QueryStat| {
        serializable || owner.is_some_and(|owner| !culprit_core::sql::reads_only_for_grammar(&q.text, owner))
    };
    // A statement whose own time is mostly lock waits is where they show; one with a little lock time isn't named
    // as their cause, nor one whose lock time MariaDB made of its whole run.
    let top = app_queries_in(snapshot, access)
        .filter(|q| takes_row_locks(q) && !crate::signals::lock_time_counts_the_run_in(snapshot, q, access))
        .filter_map(|q| {
            let lock: f64 = q
                .waits
                .iter()
                .filter(|w| category_key(&w.category) == "lock")
                .filter_map(|w| w.measured_wait_ms())
                .sum();
            (lock > 0.0).then_some((q, lock))
        })
        .max_by(|a, b| a.1.total_cmp(&b.1));
    Some(RowLockInput {
        product_name: crate::signals::engine_name(snapshot, access),
        uptime_hours: pressure.uptime_hours,
        avg_ms,
        hours,
        waits: waits.value,
        waits_per_hour: waits.unit == SignalUnit::PerHour,
        total_ms,
        statement_ms_per_hour,
        top,
    })
}

fn row_lock_cases(input: Option<RowLockInput<'_>>) -> Vec<RowLockWaits<'_>> {
    let Some(input) = input else { return Vec::new() };
    let count = if input.waits_per_hour { input.waits * input.hours } else { input.waits };
    let per_hour_ms = input.total_ms / input.hours;
    let share = input.statement_ms_per_hour.map(|statements| per_hour_ms / statements);
    let top = input.top;
    let named = top.filter(|(q, ms)| q.total_time_ms > 0.0 && ms / q.total_time_ms >= 0.5).map(|(q, _)| q);
    // Totals since the start describe the past: at most Medium, and Medium only when they are a real part of the
    // work (ten minutes an hour, or a tenth of this database's statement time) and this database's own statements
    // show it (one spends most of its time waiting on locks): the counters are every database's on the server.
    let severity = if named.is_some() && (per_hour_ms >= 10.0 * MINUTE_MS || share.is_some_and(|s| s >= 0.1)) {
        Severity::Medium
    } else {
        Severity::Low
    };
    vec![RowLockWaits {
        product_name: input.product_name,
        uptime_hours: input.uptime_hours,
        count,
        total_ms: input.total_ms,
        avg_ms: input.avg_ms,
        per_hour_ms,
        share,
        top,
        named,
        severity,
    }]
}

fn row_lock_waits_finding(snapshot: &Snapshot, r: RowLockWaits<'_>) -> Finding {
    let verdict = verdict(&r);
    let words = words(&r);
    kit::legacy("row-lock-waits", evidence(r, &snapshot.server.database), verdict, words)
}

fn evidence<'a>(r: RowLockWaits<'a>, database: &str) -> Decision<RowLockWaits<'a>> {
    let metrics = vec![
        kit::numeric(culprit_core::key!("check.row_lock_waits.metric.waits"), r.count, Unit::Count),
        kit::numeric(culprit_core::key!("check.row_lock_waits.metric.time"), r.total_ms, Unit::Ms),
        kit::numeric(culprit_core::key!("check.row_lock_waits.metric.average"), r.avg_ms, Unit::Ms),
    ];
    let queries = r.named.map_or_else(Vec::new, |query| query_refs(&[query]));
    let mut decision = kit::decision(r, "server", subject(SubjectKind::Database, database));
    decision.evidence.metrics = metrics;
    decision.evidence.queries = queries;
    decision
}

fn verdict(r: &RowLockWaits<'_>) -> Verdict {
    Verdict {
        category: Category::Queries,
        severity: r.severity,
        confidence: Confidence::Medium,
        actionability: Default::default(),
    }
}

fn words(r: &RowLockWaits<'_>) -> Words {
    let total = crate::signals::total_wait(r.total_ms);
    let average = format::duration(r.avg_ms);
    let title = t!("check.row_lock_waits.title", total = &total, since = uptime(r, false), average = &average);
    let since = uptime(r, true);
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
    if let Some((q, ms)) = r.top {
        summary.push(t!("check.row_lock_waits.summary.longest", query = query_handle(q), time = format::duration(ms)));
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
        caveats: vec![t!("check.row_lock_waits.caveat.server_wide", engine = r.product_name)],
        fix: Some(Fix { summary: t!("check.row_lock_waits.fix"), sql: None, cost: None }),
        verify: vec![t!(
            "check.row_lock_waits.verify",
            waits = culprit_core::t!("core.dashboard.tile.waits"),
            now = culprit_core::t!("core.dashboard.tile.now")
        )],
        ..Words::default()
    }
}

fn uptime(r: &RowLockWaits<'_>, opening: bool) -> String {
    let engine = r.product_name;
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

pub struct RowLockWaitsDiagnosis<'a>(kit::Bound<Option<RowLockInput<'a>>>);

impl<'a> RowLockWaitsDiagnosis<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_core::engine_ids::MYSQL)?;
        kit::Bound::from_snapshot(snapshot, row_lock_input(snapshot, access)).map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("row-lock-waits", Category::Queries, kit::MYSQL);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .pressure
            .as_ref()
            .is_some_and(|pressure| pressure.signal(culprit_core::signal_id::ROW_LOCK_AVG).is_some())
    })];
    declaration
});

impl<'a> Diagnosis for RowLockWaitsDiagnosis<'a> {
    type Case<'s> = RowLockWaits<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<RowLockWaits<'a>>>> {
        Ok(row_lock_cases(*self.0.read(scan)?)
            .into_iter()
            .map(|case| evidence(case, &scan.server().database))
            .collect())
    }

    fn verdict(&self, case: &RowLockWaits<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &RowLockWaits<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(RowLockWaitsDiagnosis<'_>);
