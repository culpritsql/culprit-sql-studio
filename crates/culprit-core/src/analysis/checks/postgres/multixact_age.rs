//! Attach the captured native MultiXact readings to the registered diagnosis.

use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::Contributed;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_postgres_knowledge::multixact::{AgeReading, MultixactAgeDiagnosis};

fn has_multixacts(s: &Snapshot) -> bool {
    crate::facts::postgres::multixacts(s).next().is_some()
}

pub fn multixact_age_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::multixact::DECLARATION.info(
        engines.roster().engines(),
        t!("check.multixact_age.info.title"),
        t!("check.multixact_age.info.description"),
    )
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
    MultixactAgeDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), ages))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
