//! Bind the admitted counter population to the portable operational-error diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::Observation;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::operational_errors::OperationalErrorsDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};

const ID: &str = "operational-errors";

pub fn operational_errors_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.operational_errors.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.operational_errors.info.description"),
    }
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
    OperationalErrorsDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(origin, source.wire().counters().cloned().collect()),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
