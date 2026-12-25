//! The `integrity-check-overdue` check: physical database consistency check (`DBCC CHECKDB` / checksum verification) is overdue.

use super::*;
use culprit_check_kit::evidence::requirements::{PostureMeasure, Requirement};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::OptIn,
    ..CheckDecl::new(
        SharedCheck::IntegrityCheckOverdue,
        Category::Posture,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Posture(PostureMeasure::IntegrityCheck)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.integrity_check_overdue.info.title"),
            description: culprit_model::t!("check.integrity_check_overdue.info.description"),
        },
    )
});

posture_rule!(decide, |_| Some(FindingCause::IntegrityCheckAge));

const MAX_INTEGRITY_AGE_DAYS: f64 = 14.0;

#[derive(Clone, Copy)]
enum Overdue {
    DaysSinceCheck(f64),
    /// No check is recorded for a database this old. One may have run on a restored copy or on another replica.
    NoRecord(f64),
}

pub struct Case {
    production: bool,
    overdue: Overdue,
}

fn decide(scan: &Scan<'_>, evidence: &PostureSnapshot) -> Option<Case> {
    let too_long = |days: &f64| days.is_finite() && *days > MAX_INTEGRITY_AGE_DAYS;
    let overdue = match evidence.last_integrity_check_days {
        Some(days) => Some(days).filter(too_long).map(Overdue::DaysSinceCheck),
        None => evidence.days_without_integrity_check.filter(too_long).map(Overdue::NoRecord),
    }?;
    Some(Case { production: scan.environment().is_production(), overdue })
}

fn metrics(case: &Case) -> Result<Vec<MetricEvidence>> {
    let metric = match case.overdue {
        Overdue::DaysSinceCheck(days) => number("check.integrity_check_overdue.metric.days", days, Unit::Days),
        Overdue::NoRecord(age) => number("check.integrity_check_overdue.metric.database_days", age, Unit::Days),
    }?;
    Ok(vec![metric])
}

fn judge(case: &Case) -> Verdict {
    let long_ago = matches!(case.overdue, Overdue::DaysSinceCheck(days) if days > 30.0);
    let severity = if case.production && long_ago { Severity::High } else { Severity::Medium };
    verdict(severity, Actionability::NeedsAttention)
}

fn word(wording: &Wording<'_>, case: &Case) -> Words {
    let db = &wording.server().database;
    let words = match case.overdue {
        Overdue::DaysSinceCheck(days) => {
            let days = format::count(days.round());
            Words {
                title: t!("check.integrity_check_overdue.title", database = db, days = &days),
                summary: t!("check.integrity_check_overdue.summary", database = db, days = &days),
                metric_labels: vec![t!("check.integrity_check_overdue.metric.days")],
                impact_label: t!("check.integrity_check_overdue.impact", days = &days),
                verify: vec![t!("check.integrity_check_overdue.verify")],
                ..Default::default()
            }
        }
        Overdue::NoRecord(age) => {
            let days = format::count(age.round());
            Words {
                title: t!("check.integrity_check_overdue.title.no_record", database = db),
                summary: t!("check.integrity_check_overdue.summary.no_record", database = db, days = &days),
                metric_labels: vec![t!("check.integrity_check_overdue.metric.database_days")],
                impact_label: t!("check.integrity_check_overdue.impact.no_record"),
                verify: vec![t!("check.integrity_check_overdue.verify.no_record")],
                ..Default::default()
            }
        }
    };
    Words { fix: Some(Fix { summary: t!("check.integrity_check_overdue.fix"), sql: None, cost: None }), ..words }
}
