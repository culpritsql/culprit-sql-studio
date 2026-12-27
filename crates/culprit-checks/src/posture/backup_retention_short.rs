//! The `backup-retention-short` check: automated backup retention is shorter than policy or full backups are stale.

use super::*;
use culprit_check_kit::evidence::requirements::{PostureMeasure, Requirement};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::OptIn,
    ..CheckDecl::new(
        SharedCheck::BackupRetentionShort,
        Category::Posture,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Posture(PostureMeasure::BackupRetention)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.backup_retention_short.info.title"),
            description: culprit_model::t!("check.backup_retention_short.info.description"),
        },
    )
});

posture_rule!(decide, |case: &Case| case.stale_full.map(|_| FindingCause::FullBackupAge));

const MIN_PROD_RETENTION_DAYS: u32 = 7;
const MAX_FULL_BACKUP_AGE_DAYS: f64 = 7.0;

#[derive(Clone, Copy)]
enum Shortfall {
    Retention(u32),
    FullBackup(f64),
    /// No full backup is recorded for a database this old. There may still be one.
    NoRecord(f64),
}

pub struct Case {
    production: bool,
    shortfall: Shortfall,
    stale_full: Option<f64>,
}

fn decide(scan: &Scan<'_>, evidence: &PostureSnapshot) -> Option<Case> {
    if !scan.engine().abilities().sessions {
        return None;
    }
    let production = scan.environment().is_production();
    let min_days = if production { MIN_PROD_RETENTION_DAYS } else { 1 };
    let retention = evidence.backup_retention_days.filter(|d| *d < min_days);
    let too_long = |days: &f64| days.is_finite() && *days > MAX_FULL_BACKUP_AGE_DAYS;
    let stale_full = evidence.last_full_backup_days.filter(too_long);
    let shortfall = retention
        .map(Shortfall::Retention)
        .or_else(|| stale_full.map(Shortfall::FullBackup))
        .or_else(|| evidence.days_without_full_backup.filter(too_long).map(Shortfall::NoRecord))?;
    Some(Case { production, shortfall, stale_full })
}

fn metrics(case: &Case) -> Result<Vec<MetricEvidence>> {
    let metric = match case.shortfall {
        Shortfall::Retention(days) => {
            number("check.backup_retention_short.metric.retention_days", f64::from(days), Unit::Days)
        }
        Shortfall::FullBackup(age) => number("check.backup_retention_short.metric.last_backup_days", age, Unit::Days),
        Shortfall::NoRecord(age) => number("check.backup_retention_short.metric.database_days", age, Unit::Days),
    }?;
    Ok(vec![metric])
}

fn judge(case: &Case) -> Verdict {
    let severity = if case.production
        && (matches!(case.shortfall, Shortfall::Retention(0)) || case.stale_full.is_some_and(|age| age > 14.0))
    {
        Severity::High
    } else {
        Severity::Medium
    };
    verdict(severity, Actionability::NeedsAttention)
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    let (title, summary, label) = match case.shortfall {
        Shortfall::Retention(days) => {
            let days = format::count(f64::from(days));
            (
                t!("check.backup_retention_short.title.retention", database = db, days = &days),
                t!("check.backup_retention_short.summary.retention", database = db, days = &days),
                t!("check.backup_retention_short.metric.retention_days"),
            )
        }
        Shortfall::FullBackup(age) => {
            let days = format::count(age.round());
            (
                t!("check.backup_retention_short.title.stale_backup", database = db, days = &days),
                t!("check.backup_retention_short.summary.stale_backup", database = db, days = &days),
                t!("check.backup_retention_short.metric.last_backup_days"),
            )
        }
        Shortfall::NoRecord(age) => {
            let days = format::count(age.round());
            (
                t!("check.backup_retention_short.title.no_record", database = db),
                t!("check.backup_retention_short.summary.no_record", database = db, days = &days),
                t!("check.backup_retention_short.metric.database_days"),
            )
        }
    };
    let fix = match case.shortfall {
        Shortfall::NoRecord(_) => t!("check.backup_retention_short.fix.no_record"),
        Shortfall::Retention(_) | Shortfall::FullBackup(_) => t!("check.backup_retention_short.fix"),
    };
    Words {
        title,
        summary,
        metric_labels: vec![label],
        impact_label: t!("check.backup_retention_short.impact"),
        fix: Some(Fix { summary: fix, sql: None, cost: None }),
        verify: vec![t!("check.backup_retention_short.verify")],
        ..Default::default()
    }
}
