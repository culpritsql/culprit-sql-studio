//! Age of the oldest recorded MultiXact and the risk of refusing row-locking writes.

use crate::{PostgresCheck, maintenance::FreezeAge};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, Verdict, Wording,
    Words, evidence::requirements::Requirement, outlook::SoonFull,
};
use culprit_model::{
    MetricKey, Result, Unit,
    finding::{DashboardSignalSlot, FindingFacts, Subject, SubjectKind},
    outlook::LimitReading,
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

impl<'s> From<&'s FreezeAge> for AgeReading<'s> {
    fn from(read: &'s FreezeAge) -> Self {
        Self { subject: &read.subject, age: read.age, freeze_max_age: read.freeze_max_age }
    }
}

/// An age below the default limit may still be past the server's own, so an unread limit proves nothing.
pub fn every_limit_is_known<'s>(ages: impl IntoIterator<Item = &'s FreezeAge>) -> bool {
    let mut ages = ages.into_iter().peekable();
    ages.peek().is_some() && ages.all(|age| age.freeze_max_age.is_some())
}

/// The oldest MultiXact age past the point where vacuum should have advanced it, and how close it is to the limit. Or an
/// age that grows so fast that the IDs run out within weeks.
pub struct MultixactAge<'s> {
    oldest: AgeReading<'s>,
    severity: Severity,
    soon: Option<SoonFull>,
}

fn assess<'s>(ages: &[AgeReading<'s>], soon: Option<SoonFull>) -> Option<MultixactAge<'s>> {
    let past = ages.iter().filter_map(|&oldest| {
        let risk = crate::checks::multixact_age(oldest.age, oldest.freeze_max_age)?;
        Some((oldest, risk.severity))
    });
    let past = past.max_by(|(a, _), (b, _)| a.age.total_cmp(&b.age));
    match (past, soon) {
        (Some((oldest, severity)), soon) => {
            let severity = soon.as_ref().map_or(severity, |soon| soon.severity.max(severity));
            Some(MultixactAge { oldest, severity, soon })
        }
        (None, Some(soon)) => Some(MultixactAge { oldest: *oldest(ages)?, severity: soon.severity, soon: Some(soon) }),
        (None, None) => None,
    }
}

/// The database is as old as its oldest table, and both can be among them.
fn oldest<'a, 's>(ages: &'a [AgeReading<'s>]) -> Option<&'a AgeReading<'s>> {
    ages.iter().max_by(|a, b| a.age.total_cmp(&b.age))
}

fn limit_of(age: &AgeReading<'_>) -> LimitReading {
    crate::xid_age::ids_used("multixact-ids", age.age)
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
    let (title, summary) = match &case.soon {
        Some(soon) => (
            t!("check.multixact_age.title.course", days = soon.days()),
            format!("{} {}", t!("check.multixact_age.summary.course", subject = age.subject), soon.sentence()),
        ),
        None => (
            t!("check.multixact_age.title", age = format::count(age.age), subject = age.subject),
            t!("check.multixact_age.summary"),
        ),
    };
    Words {
        title,
        summary,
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
        PostgresCheck::MultixactAge,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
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

    fn limits(&self, scan: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(oldest(scan.contribution(&self.ages)?).map(limit_of).into_iter().collect())
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let ages = scan.contribution(&self.ages)?;
        let soon = oldest(ages).and_then(|age| scan.soon_full(&limit_of(age)));
        let Some(case) = assess(ages, soon) else {
            return Ok(Vec::new());
        };
        let database = &scan.server().database;
        let age = case.oldest;
        let outlook = case.soon.as_ref().map(|soon| soon.outlook.clone());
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
            facts: FindingFacts { outlook, ..Default::default() },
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_database_must_supply_a_limit_before_a_safe_age_can_be_established() {
        let first = FreezeAge { subject: "shop".into(), age: 2_000.0, freeze_max_age: Some(400_000_000.0) };
        let second = FreezeAge { subject: "analytics".into(), age: 1_000.0, freeze_max_age: None };
        assert!(!every_limit_is_known([]));
        assert!(every_limit_is_known([&first]));
        assert!(!every_limit_is_known([&first, &second]));
        assert!(!every_limit_is_known([&second]));
    }
}
