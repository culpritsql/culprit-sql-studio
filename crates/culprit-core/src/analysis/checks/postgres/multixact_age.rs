//! The `multixact-age` check: PostgreSQL's MultiXact age limit, independent of transaction ID age, which can reject
//! row-locking writes even when ordinary transaction ID age is healthy.

use crate::analysis::checks::config::kit;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use std::sync::LazyLock;

use crate::analysis::checks::maintenance::*;
use crate::analysis::evidence::Requirement as Evidence;
use crate::operations::FreezeAge;
use culprit_model::t;
pub use culprit_postgres_knowledge::multixact::MultixactAge;
use culprit_postgres_knowledge::multixact::{self, AgeReading};

fn has_multixacts(s: &Snapshot) -> bool {
    crate::facts::postgres::multixacts(s).next().is_some()
}

pub fn multixact_age_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.multixact_age.info.title"),
        category: Category::Maintenance,
        engines: vec![crate::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.multixact_age.info.description"),
    }
}

check!(
    MultixactAgeCheck: multixact_age_info,
    decide = multixact_ages,
    render = multixact_age_finding,
    case<'s> = MultixactAge<'s>,
    evidence = &[Evidence::ObservedFn(has_multixacts, &[crate::source_id::MULTIXACTS])],
);

fn multixact_ages(s: &Snapshot) -> Vec<MultixactAge<'_>> {
    multixact_ages_from(crate::facts::postgres::multixacts(s))
}

fn multixact_ages_from<'s>(ages: impl IntoIterator<Item = &'s FreezeAge>) -> Vec<MultixactAge<'s>> {
    multixact::assess(ages.into_iter().map(|age| AgeReading {
        subject: &age.subject,
        age: age.age,
        freeze_max_age: age.freeze_max_age,
    }))
    .into_iter()
    .collect()
}

fn multixact_age_finding(s: &Snapshot, case: MultixactAge<'_>) -> Finding {
    let decision = multixact_decision(&s.server.database, case);
    let verdict = multixact::verdict(&decision.case);
    let words = multixact::words(&decision.case);
    kit::assemble_finding("multixact-age", decision, verdict, words)
}

fn multixact_decision<'a>(database: &str, case: MultixactAge<'a>) -> Decision<MultixactAge<'a>> {
    let age = case.oldest;
    let mut decision = kit::decision(case, database, subject(SubjectKind::Database, database));
    decision.evidence.metrics = vec![
        kit::numeric("check.multixact_age.metric.age", age.age, Unit::Count),
        kit::text("check.multixact_age.metric.oldest", age.subject),
    ];
    decision
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("multixact-age", Category::Maintenance, kit::POSTGRES);
    declaration.requires = &[Requirement::Source(crate::source_id::MULTIXACTS)];
    declaration.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct MultixactAgeDiagnosis<'a>(kit::Bound<Vec<&'a FreezeAge>>);

impl<'a> MultixactAgeDiagnosis<'a> {
    pub fn from_snapshot(source: &'a Snapshot, access: crate::EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&source.server.engine)?;
        access.require_owner(crate::engine_ids::POSTGRES)?;
        Ok(Self(kit::Bound::from_snapshot(source, crate::facts::postgres::multixacts(source).collect())?))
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
        multixact::verdict(case)
    }

    fn word(&self, _wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        multixact::words(case)
    }
}

culprit_check_kit::diagnose!(MultixactAgeDiagnosis<'_>);
