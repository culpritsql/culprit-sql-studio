//! Bind admitted statement and plan context to the lock-wait diagnosis.

use super::{Finding, log_lock_waits};
#[cfg(test)]
use crate::QueryStat;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::lock_time::LockTimeDiagnosis;
#[cfg(test)]
use culprit_model::t;
use culprit_model::waits::WaitClass;

check!(
    LockTimeCheck: culprit_checks::lock_time::DECLARATION,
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
