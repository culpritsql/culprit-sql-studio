//! Diagnose a filling transaction log from its selected capacity evidence and reuse reason.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words,
    evidence::Requirement, workload_finding::number,
};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::{CheckId, EngineOwners, Fix, Result, Severity, Unit, format, key, t};

const LOG_REUSE_WARNING_PERCENT: u32 = 75;
const LOG_REUSE_HIGH_PERCENT: u32 = 85;

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LogReading {
    pub name: String,
    pub subject_key: String,
    pub reading: LogOccupancyReading,
    pub reuse_wait: Option<String>,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum LogOccupancyReading {
    Exact(LogBytes<String>),
    Chart(LogBytes<f64>),
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LogBytes<N> {
    pub total_bytes: N,
    pub used_bytes: N,
    pub limit_bytes: Option<N>,
    pub growth_enabled: Option<bool>,
}

pub struct LogReuseDiagnosis {
    declaration: CheckDecl,
    readings: Contributed<Vec<LogReading>>,
}

impl LogReuseDiagnosis {
    pub fn bind(readings: Contributed<Vec<LogReading>>) -> Self {
        let mut declaration =
            CheckDecl::new(CheckId::parse("log-reuse-blocked").expect("declared check ID"), Category::Configuration);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.requires = &[Requirement::Source("log_capacity")];
        Self { declaration, readings }
    }
}

impl Diagnosis for LogReuseDiagnosis {
    type Case<'s> = BlockedLog;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let readings = scan.contribution(&self.readings)?;
        Ok(readings
            .iter()
            .filter_map(|reading| {
                let occupancy = match &reading.reading {
                    LogOccupancyReading::Exact(bytes) => exact_log_occupancy(bytes),
                    LogOccupancyReading::Chart(bytes) => chart_log_occupancy(bytes),
                }?;
                let reason = reading.reuse_wait.as_deref()?;
                let blocker = LogReuseBlocker::from_native(reason)?;
                // Routine log backups under 85% with autogrowth headroom are normal full-recovery cycling.
                if blocker == LogReuseBlocker::LogBackup && !occupancy.constrained && occupancy.share < 0.85 {
                    return None;
                }
                let case = BlockedLog {
                    name: reading.name.clone(),
                    reason: reason.into(),
                    blocker,
                    used: occupancy.used,
                    capacity: occupancy.capacity,
                    free: occupancy.free,
                    share: occupancy.share,
                    constrained: occupancy.constrained,
                    high: occupancy.high,
                };
                Some(decision(case, reading.subject_key.clone()))
            })
            .collect())
    }

    fn verdict(&self, case: &BlockedLog) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &BlockedLog) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(LogReuseDiagnosis);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogReuseBlocker {
    ActiveTransaction,
    Replication,
    Replica,
    LogBackup,
    Other,
}

impl LogReuseBlocker {
    fn from_native(reason: &str) -> Option<Self> {
        let normalized = reason.trim().to_ascii_uppercase();
        if normalized.is_empty() || matches!(normalized.as_str(), "NOTHING" | "CHECKPOINT") {
            return None;
        }
        Some(match normalized.as_str() {
            "ACTIVE_TRANSACTION" | "XTP_CHECKPOINT" => Self::ActiveTransaction,
            "REPLICATION" => Self::Replication,
            "AVAILABILITY_REPLICA" | "DATABASE_MIRRORING" | "SLOG_SCAN" => Self::Replica,
            "LOG_BACKUP" | "ACTIVE_BACKUP_OR_RESTORE" => Self::LogBackup,
            _ => Self::Other,
        })
    }
}

pub struct BlockedLog {
    name: String,
    used: f64,
    capacity: f64,
    free: f64,
    share: f64,
    constrained: bool,
    high: bool,
    reason: String,
    blocker: LogReuseBlocker,
}

struct LogOccupancy {
    used: f64,
    capacity: f64,
    free: f64,
    share: f64,
    constrained: bool,
    high: bool,
}

fn exact_log_occupancy(space: &LogBytes<String>) -> Option<LogOccupancy> {
    let total = space.total_bytes.parse::<u64>().ok()?;
    let used = space.used_bytes.parse::<u64>().ok()?;
    if total == 0 || used > total {
        return None;
    }
    let limit = space.limit_bytes.as_deref().map(str::parse::<u64>).transpose().ok()?;
    let hard = space.growth_enabled == Some(false);
    let capacity = if hard { total } else { limit.filter(|limit| *limit >= total).unwrap_or(total) };
    let at_least = |percent: u32| u128::from(used) * 100 >= u128::from(capacity) * u128::from(percent);
    if !at_least(LOG_REUSE_WARNING_PERCENT) {
        return None;
    }
    let constrained = hard || limit.is_some_and(|limit| limit <= total);
    Some(LogOccupancy {
        used: used as f64,
        capacity: capacity as f64,
        free: (capacity - used) as f64,
        share: used as f64 / capacity as f64,
        constrained,
        high: constrained && at_least(LOG_REUSE_HIGH_PERCENT),
    })
}

fn chart_log_occupancy(space: &LogBytes<f64>) -> Option<LogOccupancy> {
    if !space.total_bytes.is_finite()
        || !space.used_bytes.is_finite()
        || space.total_bytes <= 0.0
        || space.used_bytes < 0.0
        || space.used_bytes > space.total_bytes
    {
        return None;
    }
    let hard = space.growth_enabled == Some(false);
    let capacity = if hard {
        space.total_bytes
    } else {
        space.limit_bytes.filter(|limit| *limit >= space.total_bytes).unwrap_or(space.total_bytes)
    };
    let share = space.used_bytes / capacity;
    if share < f64::from(LOG_REUSE_WARNING_PERCENT) / 100.0 {
        return None;
    }
    let constrained = hard || space.limit_bytes.is_some_and(|limit| limit <= space.total_bytes);
    Some(LogOccupancy {
        used: space.used_bytes,
        capacity,
        free: (capacity - space.used_bytes).max(0.0),
        share,
        constrained,
        high: constrained && share >= f64::from(LOG_REUSE_HIGH_PERCENT) / 100.0,
    })
}

fn verdict(case: &BlockedLog) -> Verdict {
    Verdict {
        actionability: Actionability::NeedsAttention,
        category: Category::Configuration,
        severity: if case.high { Severity::High } else { Severity::Medium },
        confidence: Confidence::High,
    }
}

fn metrics(case: &BlockedLog) -> Vec<culprit_check_kit::MetricEvidence> {
    vec![
        number(key!("check.log_reuse_blocked.metric.used"), case.used, Unit::Bytes),
        number(key!("check.log_reuse_blocked.metric.capacity"), case.capacity, Unit::Bytes),
        number(key!("check.log_reuse_blocked.metric.free"), case.free, Unit::Bytes),
    ]
}

fn decision(case: BlockedLog, subject_key: String) -> Decision<BlockedLog> {
    Decision {
        subject_key,
        subject: Subject { kind: SubjectKind::Database, name: case.name.clone() },
        evidence: Evidence { metrics: metrics(&case), ..Default::default() },
        facts: Default::default(),
        tense: Tense::Current,
        rate_basis: Default::default(),
        case,
    }
}

fn words(case: &BlockedLog) -> Words {
    let name = &case.name;
    let mut f = Words {
        metric_labels: vec![
            t!("check.log_reuse_blocked.metric.used"),
            t!("check.log_reuse_blocked.metric.capacity"),
            t!("check.log_reuse_blocked.metric.free"),
        ],
        ..Words::default()
    };

    let share = format::percent(case.share);
    f.title = t!("check.log_reuse_blocked.title", name = name, share = &share, reason = &case.reason);
    let summary_tail = if case.constrained {
        t!("check.log_reuse_blocked.summary.constrained")
    } else {
        t!("check.log_reuse_blocked.summary.can_grow", reason = &case.reason)
    };
    f.summary = [
        t!(
            "check.log_reuse_blocked.summary.base",
            name = name,
            used = format::bytes(case.used),
            capacity = format::bytes(case.capacity),
            free = format::bytes(case.free),
            reason = &case.reason
        ),
        summary_tail,
    ]
    .join(" ");
    f.impact_label = t!("check.log_reuse_blocked.impact", share = &share, reason = &case.reason);
    let fix_summary = match case.blocker {
        LogReuseBlocker::ActiveTransaction => t!("check.log_reuse_blocked.fix.active_transaction"),
        LogReuseBlocker::Replication => t!("check.log_reuse_blocked.fix.replication"),
        LogReuseBlocker::Replica => t!("check.log_reuse_blocked.fix.replica"),
        LogReuseBlocker::LogBackup => t!("check.log_reuse_blocked.fix.log_backup"),
        LogReuseBlocker::Other => t!("check.log_reuse_blocked.fix.other", reason = &case.reason),
    };
    f.fix = Some(Fix { summary: fix_summary, sql: None, cost: None });
    f.verify = vec![t!("check.log_reuse_blocked.verify")];
    f
}
