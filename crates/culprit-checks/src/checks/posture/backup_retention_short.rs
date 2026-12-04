//! The `backup-retention-short` check: automated backup retention is shorter than policy or full backups are stale.

use super::*;

posture_check!(BackupRetentionShortCheck: backup_retention_short_info, "backup-retention-short", network_posture, BackupRetention, decide = decide);

pub fn backup_retention_short_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    legacy_info(
        &DECLARATION,
        engines,
        t!("check.backup_retention_short.info.title"),
        t!("check.backup_retention_short.info.description"),
    )
}

const MIN_PROD_RETENTION_DAYS: u32 = 7;
const MAX_FULL_BACKUP_AGE_DAYS: f64 = 7.0;

#[derive(Clone, Copy)]
enum Shortfall {
    Retention(u32),
    FullBackup(f64),
}

struct Case {
    production: bool,
    shortfall: Shortfall,
    stale_full: Option<f64>,
}

fn decide(scan: &Scan<'_>, evidence: &Measurements) -> Option<Case> {
    if !scan.engine().abilities().sessions {
        return None;
    }
    let production = scan.environment().is_production();
    let min_days = if production { MIN_PROD_RETENTION_DAYS } else { 1 };
    let retention = evidence.backup_retention_days.filter(|d| *d < min_days);
    let stale_full = evidence.last_full_backup_days.filter(|age| age.is_finite() && *age > MAX_FULL_BACKUP_AGE_DAYS);
    let shortfall = retention.map(Shortfall::Retention).or_else(|| stale_full.map(Shortfall::FullBackup))?;
    Some(Case { production, shortfall, stale_full })
}

fn metrics(case: &Case) -> Result<Vec<MetricEvidence>> {
    let metric = match case.shortfall {
        Shortfall::Retention(days) => {
            number("check.backup_retention_short.metric.retention_days", f64::from(days), Unit::Days)
        }
        Shortfall::FullBackup(age) => number("check.backup_retention_short.metric.last_backup_days", age, Unit::Days),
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
    };
    Words {
        title,
        summary,
        metric_labels: vec![label],
        impact_label: t!("check.backup_retention_short.impact"),
        fix: Some(Fix { summary: t!("check.backup_retention_short.fix"), sql: None, cost: None }),
        verify: vec![t!("check.backup_retention_short.verify")],
        ..Default::default()
    }
}
