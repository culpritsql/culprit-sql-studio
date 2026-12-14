//! Age of the oldest recorded MultiXact and the risk of refusing row-locking writes.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, Verdict, Wording,
    Words, evidence::requirements::Requirement,
};
use culprit_model::{
    CheckId, MetricKey, Result, Unit,
    finding::{DashboardSignalSlot, Subject, SubjectKind},
};
use std::sync::LazyLock;

use culprit_model::{
    Fix, Severity,
    finding::{Actionability, Category, Confidence},
    format, t,
};

#[derive(Clone, Copy, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("multixact-age").expect("declared check ID"),
        Category::Maintenance,
        &[Requirement::Additional(&[crate::scan_sources::MULTIXACTS.name])],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.multixact_age.info.title"),
            description: culprit_model::t!("check.multixact_age.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct MultixactAgeDiagnosis<'a> {
    ages: Contributed<Vec<AgeReading<'a>>>,
}

impl<'a> MultixactAgeDiagnosis<'a> {
    pub fn bind(ages: Contributed<Vec<AgeReading<'a>>>) -> Self {
        Self { ages }
    }
}

impl<'a> Diagnosis for MultixactAgeDiagnosis<'a> {
    type Case<'s> = MultixactAge<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let Some(case) = assess(scan.contribution(&self.ages)?.iter().copied()) else {
            return Ok(Vec::new());
        };
        let database = &scan.server().database;
        let age = case.oldest;
        let metric = |key, value| MetricEvidence { key: Some(MetricKey::parse(key).expect("metric key")), value };
        Ok(vec![Decision {
            case,
            subject_key: database.clone(),
            subject: Subject { kind: SubjectKind::Database, name: database.clone() },
            evidence: culprit_check_kit::Evidence {
                metrics: vec![
                    metric("check.multixact_age.metric.age", MetricValue::Number { value: age.age, unit: Unit::Count }),
                    metric("check.multixact_age.metric.oldest", MetricValue::Text(age.subject.into())),
                ],
                ..Default::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: culprit_check_kit::Tense::Current,
        }])
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(MultixactAgeDiagnosis<'_>);
