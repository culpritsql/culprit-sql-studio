//! Bind admitted statement and plan context to the lock-wait diagnosis.

use super::{Category, CheckInfo, Finding, log_lock_waits, query_handle_of, t};
#[cfg(test)]
use crate::QueryStat;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::lock_time::LockTimeDiagnosis;
use culprit_model::waits::WaitClass;

const ID: &str = "lock-time";

pub fn lock_time_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.lock_time.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.lock_time.info.description"),
    }
}

check!(
    LockTimeCheck: lock_time_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Waits(WaitClass::Lock))],
);

pub(crate) fn bind<'s>(source: crate::ResolvedSnapshot<'s>, scan: &Scan<'_>) -> LockTimeDiagnosis<'s> {
    LockTimeDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        source.policies(),
        crate::analysis::portable::scan_origin(source, scan.base()),
        source.plans(),
        log_lock_waits,
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan))
}

#[cfg(test)]
mod tests;
