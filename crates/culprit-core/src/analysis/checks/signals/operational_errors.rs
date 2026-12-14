//! Bind the admitted counter population to the portable operational-error diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_check_kit::evidence::requirements::Observation;
use culprit_checks::operational_errors::OperationalErrorsDiagnosis;
use culprit_model::finding::CheckInfo;
use culprit_model::{SnapshotBase, t};

pub fn operational_errors_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::operational_errors::DECLARATION.info(
        engines.roster().engines(),
        t!("check.operational_errors.info.title"),
        t!("check.operational_errors.info.description"),
    )
}

check!(
    OperationalErrorsCheck: operational_errors_info,
    kit = run,
    evidence = &[Evidence::Observed(
        Observation::OperationalCounters,
        &[
            crate::source_id::ARCHIVER,
            crate::source_id::SUBSCRIPTION_ERRORS,
            crate::source_id::STANDBY_CONFLICTS,
            crate::source_id::REDO_PRESSURE,
        ],
    )],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> OperationalErrorsDiagnosis {
    let origin = crate::analysis::portable::scan_origin(source, base);
    OperationalErrorsDiagnosis::bind(Contributed::new(origin, source.wire().counters().cloned().collect()))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
