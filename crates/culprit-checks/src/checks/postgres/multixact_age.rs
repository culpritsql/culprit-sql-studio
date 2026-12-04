//! The `multixact-age` check: PostgreSQL's MultiXact age limit, independent of transaction ID age, which can reject
//! row-locking writes even when ordinary transaction ID age is healthy.

use crate::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::checks::maintenance::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::operations::FreezeAge;
use culprit_model::finding::Actionability;
use culprit_model::t;

fn has_multixacts(s: &Snapshot) -> bool {
    culprit_core::facts::postgres::multixacts(s).next().is_some()
}

pub fn multixact_age_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.multixact_age.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.multixact_age.info.description"),
    }
}

check!(
    MultixactAgeCheck: multixact_age_info,
    decide = multixact_ages,
    render = multixact_age_finding,
    case<'s> = MultixactAge<'s>,
    evidence = &[Evidence::ObservedFn(has_multixacts, &[culprit_core::source_id::MULTIXACTS])],
);

/// The oldest MultiXact age past the point where vacuum should have advanced it, and how close it is to the limit.
pub struct MultixactAge<'s> {
    oldest: &'s FreezeAge,
    severity: Severity,
}

/// The oldest subject whose MultiXact age is past twice its freeze age (at least 500M, 800M when unknown, never
/// later than 1.2B): one finding for the database.
fn multixact_ages(s: &Snapshot) -> Vec<MultixactAge<'_>> {
    multixact_ages_from(culprit_core::facts::postgres::multixacts(s))
}

fn multixact_ages_from<'s>(ages: impl IntoIterator<Item = &'s FreezeAge>) -> Vec<MultixactAge<'s>> {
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
        .into_iter()
        .collect()
}

fn multixact_age_finding(s: &Snapshot, case: MultixactAge<'_>) -> Finding {
    let decision = multixact_decision(&s.server.database, case);
    let verdict = verdict(&decision.case);
    let words = words(&decision.case);
    kit::legacy("multixact-age", decision, verdict, words)
}

fn multixact_decision<'a>(database: &str, case: MultixactAge<'a>) -> Decision<MultixactAge<'a>> {
    let age = case.oldest;
    let mut decision = kit::decision(case, database, subject(SubjectKind::Database, database));
    decision.evidence.metrics = vec![
        kit::numeric("check.multixact_age.metric.age", age.age, Unit::Count),
        kit::text("check.multixact_age.metric.oldest", age.subject.clone()),
    ];
    decision
}

fn verdict(case: &MultixactAge<'_>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Actionability::OptionalImprovement,
        category: Category::Maintenance,
    }
}

fn words(case: &MultixactAge<'_>) -> Words {
    let age = case.oldest;
    Words {
        title: t!("check.multixact_age.title", age = format::count(age.age), subject = &age.subject),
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

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("multixact-age", Category::Maintenance, kit::POSTGRES);
    declaration.requires = &[Requirement::Source(culprit_core::source_id::MULTIXACTS)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct MultixactAgeDiagnosis<'a>(kit::Bound<Vec<&'a FreezeAge>>);

impl<'a> MultixactAgeDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: culprit_core::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(culprit_core::engine_ids::POSTGRES)?;
        Ok(Self(kit::Bound::from_snapshot(source, culprit_core::facts::postgres::multixacts(source).collect())?))
    }
}

impl<'a> Diagnosis for MultixactAgeDiagnosis<'a> {
    type Case<'s> = MultixactAge<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(multixact_ages_from(self.0.read(scan)?.iter().copied())
            .into_iter()
            .map(|case| multixact_decision(&scan.server().database, case))
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(MultixactAgeDiagnosis<'_>);
