//! Attach the captured native MultiXact readings to the registered diagnosis.
use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};
use culprit_postgres_knowledge::multixact::{AgeReading, MultixactAgeDiagnosis};

const ID: &str = "multixact-age";

fn has_multixacts(s: &Snapshot) -> bool {
    crate::facts::postgres::multixacts(s).next().is_some()
}

pub fn multixact_age_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.multixact_age.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.multixact_age.info.description"),
    })
}

check!(
    MultixactAgeCheck: multixact_age_info,
    kit = run,
    evidence = &[Evidence::ObservedFn(has_multixacts, &[crate::source_id::MULTIXACTS])],
);

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &culprit_model::SnapshotBase,
) -> MultixactAgeDiagnosis<'a> {
    let ages = crate::facts::postgres::multixacts(source.wire())
        .map(|age| AgeReading { subject: &age.subject, age: age.age, freeze_max_age: age.freeze_max_age })
        .collect();
    MultixactAgeDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), ages),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}
