//! Diagnose a filling transaction log from its selected capacity evidence and reuse reason.

use crate::MssqlCheck;
use std::sync::LazyLock;

use super::allocation::{AllocationReading, LOG_CAPACITY_SOURCE};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words,
    evidence::requirements::{Observation, Requirement},
    workload_finding::number,
};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::{Fix, Result, Severity, Unit, key, t};
use culprit_model::{file_kind::FileKind, resources::FileScope};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

const LOG_REUSE_WARNING_PERCENT: u32 = 75;
const LOG_REUSE_HIGH_PERCENT: u32 = 85;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::LogReuseBlocked,
        Category::Configuration,
        &[Requirement::Observed(Observation::Spaces, &[LOG_CAPACITY_SOURCE])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.log_reuse_blocked.info.title"),
            description: culprit_model::t!("check.log_reuse_blocked.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

pub struct LogReuseDiagnosis {
    readings: Contributed<Vec<AllocationReading>>,
}

impl LogReuseDiagnosis {
    pub fn bind(readings: Contributed<Vec<AllocationReading>>) -> Self {
        Self { readings }
    }
}

impl Diagnosis for LogReuseDiagnosis {
    type Case<'s> = BlockedLog;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let readings = scan.contribution(&self.readings)?;
        Ok(readings
            .iter()
            .filter_map(|reading| {
                if reading.kind != FileKind::Log || reading.scope == FileScope::Server {
                    return None;
                }
                let occupancy = reading.reading.qualify(LOG_REUSE_WARNING_PERCENT, LOG_REUSE_HIGH_PERCENT)?;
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
                    high: occupancy.constrained && occupancy.attention,
                };
                Some(decision(case, reading))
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

/// Whether `reason` is one of SQL Server's own.
pub fn is_reuse_reason(reason: &str) -> bool {
    REUSE_WAITS.contains(&reason)
}

/// What `sys.databases` can give in `log_reuse_wait_desc`.
const REUSE_WAITS: &[&str] = &[
    "ACTIVE_BACKUP_OR_RESTORE",
    "ACTIVE_TRANSACTION",
    "AVAILABILITY_REPLICA",
    "CHECKPOINT",
    "DATABASE_MIRRORING",
    "DATABASE_SNAPSHOT_CREATION",
    "LOG_BACKUP",
    "LOG_SCAN",
    "NOTHING",
    "OLDEST_PAGE",
    "OTHER_TRANSIENT",
    "REPLICATION",
    "SLOG_SCAN",
    "XTP_CHECKPOINT",
];

/// The reason as SQL Server names it.
pub(super) fn reuse_wait(reason: &str) -> MessageValue {
    MessageValue::one_of(reason, REUSE_WAITS)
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

fn decision(case: BlockedLog, reading: &AllocationReading) -> Decision<BlockedLog> {
    Decision {
        subject_key: reading.subject_key.clone(),
        subject: Subject { kind: SubjectKind::Database, name: case.name.clone() },
        evidence: Evidence { metrics: metrics(&case), ..Default::default() },
        facts: reading.facts(),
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

    let share = MessageValue::Percent(case.share);
    let reason = &reuse_wait(&case.reason);
    f.title = message!("check.log_reuse_blocked.title", name = name, share = &share, reason = reason).render();
    let summary_tail = if case.constrained {
        message!("check.log_reuse_blocked.summary.constrained")
    } else {
        message!("check.log_reuse_blocked.summary.can_grow", reason = reason)
    };
    f.summary = Message::paragraph(vec![
        message!(
            "check.log_reuse_blocked.summary.base",
            name = name,
            used = MessageValue::Bytes(case.used),
            capacity = MessageValue::Bytes(case.capacity),
            free = MessageValue::Bytes(case.free),
            reason = reason
        ),
        summary_tail,
    ])
    .render();
    f.impact_label = message!("check.log_reuse_blocked.impact", share = &share, reason = reason).render();
    let fix_summary = match case.blocker {
        LogReuseBlocker::ActiveTransaction => t!("check.log_reuse_blocked.fix.active_transaction"),
        LogReuseBlocker::Replication => t!("check.log_reuse_blocked.fix.replication"),
        LogReuseBlocker::Replica => t!("check.log_reuse_blocked.fix.replica"),
        LogReuseBlocker::LogBackup => t!("check.log_reuse_blocked.fix.log_backup"),
        LogReuseBlocker::Other => message!("check.log_reuse_blocked.fix.other", reason = reason).render(),
    };
    f.fix = Some(Fix { summary: fix_summary, sql: None, cost: None });
    f.verify = vec![t!("check.log_reuse_blocked.verify")];
    f
}
