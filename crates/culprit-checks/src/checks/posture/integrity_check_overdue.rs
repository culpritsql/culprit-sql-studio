//! The `integrity-check-overdue` check: physical database consistency check (`DBCC CHECKDB` / checksum verification) is overdue.

use super::*;

posture_check!(IntegrityCheckOverdueCheck: integrity_check_overdue_info, "integrity-check-overdue", server_posture, IntegrityCheck, decide = decide);

pub fn integrity_check_overdue_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    legacy_info(
        &DECLARATION,
        engines,
        t!("check.integrity_check_overdue.info.title"),
        t!("check.integrity_check_overdue.info.description"),
    )
}

const MAX_INTEGRITY_AGE_DAYS: f64 = 14.0;

struct Case {
    production: bool,
    days_since_check: f64,
}

fn decide(scan: &Scan<'_>, evidence: &Measurements) -> Option<Case> {
    let days_since_check =
        evidence.last_integrity_check_days.filter(|days| days.is_finite() && *days > MAX_INTEGRITY_AGE_DAYS)?;
    Some(Case { production: scan.environment().is_production(), days_since_check })
}

fn metrics(case: &Case) -> Result<Vec<MetricEvidence>> {
    Ok(vec![number("check.integrity_check_overdue.metric.days", case.days_since_check, Unit::Days)?])
}

fn judge(case: &Case) -> Verdict {
    let severity = if case.production && case.days_since_check > 30.0 { Severity::High } else { Severity::Medium };
    verdict(severity, Actionability::NeedsAttention)
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    let days = format::count(case.days_since_check.round());
    Words {
        title: t!("check.integrity_check_overdue.title", database = db, days = &days),
        summary: t!("check.integrity_check_overdue.summary", database = db, days = &days),
        metric_labels: vec![t!("check.integrity_check_overdue.metric.days")],
        impact_label: t!("check.integrity_check_overdue.impact", days = &days),
        fix: Some(Fix { summary: t!("check.integrity_check_overdue.fix"), sql: None, cost: None }),
        verify: vec![t!("check.integrity_check_overdue.verify")],
        ..Default::default()
    }
}
