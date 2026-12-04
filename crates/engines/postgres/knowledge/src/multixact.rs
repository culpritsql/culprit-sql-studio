//! Age of the oldest recorded MultiXact and the risk of refusing row-locking writes.

use culprit_check_kit::{Verdict, Words};
use culprit_model::{
    Fix, Severity,
    finding::{Actionability, Category, Confidence},
    format, t,
};

#[derive(Clone, Copy)]
pub struct AgeReading<'s> {
    pub subject: &'s str,
    pub age: f64,
    pub freeze_max_age: Option<f64>,
}

/// The oldest MultiXact age past the point where vacuum should have advanced it, and how close it is to the limit.
pub struct MultixactAge<'s> {
    pub oldest: AgeReading<'s>,
    severity: Severity,
}

pub fn assess<'s>(ages: impl IntoIterator<Item = AgeReading<'s>>) -> Option<MultixactAge<'s>> {
    ages.into_iter()
        .filter(|a| {
            a.age.is_finite()
                && a.age
                    >= a.freeze_max_age
                        .filter(|v| v.is_finite() && *v > 0.0)
                        .map(|v| (v * 2.0).max(500_000_000.0))
                        .unwrap_or(800_000_000.0)
                        .min(1_200_000_000.0)
        })
        .max_by(|a, b| a.age.total_cmp(&b.age))
        .map(|oldest| MultixactAge {
            oldest,
            severity: if oldest.age >= 1_200_000_000.0 { Severity::High } else { Severity::Medium },
        })
}

pub fn verdict(case: &MultixactAge<'_>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Actionability::OptionalImprovement,
        category: Category::Maintenance,
    }
}

pub fn words(case: &MultixactAge<'_>) -> Words {
    let age = case.oldest;
    Words {
        title: t!("check.multixact_age.title", age = format::count(age.age), subject = age.subject),
        summary: t!("check.multixact_age.summary"),
        impact_label: t!("check.multixact_age.impact", age = format::count(age.age)),
        metric_labels: vec![t!("check.multixact_age.metric.age"), t!("check.multixact_age.metric.oldest")],
        fix: Some(Fix {
            summary: t!("check.multixact_age.fix"),
            sql: None,
            cost: Some(t!("check.multixact_age.fix_cost")),
        }),
        verify: vec![t!("check.multixact_age.verify")],
        ..Words::default()
    }
}
