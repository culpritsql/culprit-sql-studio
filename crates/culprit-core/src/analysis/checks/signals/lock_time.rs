//! Bind admitted statement and plan context to the lock-wait diagnosis.

use super::{CheckInfo, Finding, log_lock_waits, t};
#[cfg(test)]
use crate::QueryStat;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::lock_time::LockTimeDiagnosis;
use culprit_model::waits::WaitClass;

pub fn lock_time_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::lock_time::DECLARATION.info(
        engines.roster().engines(),
        t!("check.lock_time.info.title"),
        t!("check.lock_time.info.description"),
    )
}

check!(
    LockTimeCheck: lock_time_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Waits(WaitClass::Lock))],
);

pub(crate) fn bind<'s>(source: crate::ResolvedSnapshot<'s>, scan: &Scan<'_>) -> LockTimeDiagnosis<'s> {
    LockTimeDiagnosis::bind(
        source.policies(),
        crate::analysis::portable::scan_origin(source, scan.base()),
        log_lock_waits,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.scan()))
}

#[cfg(test)]
mod tests;
