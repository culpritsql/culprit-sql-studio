//! Bind admitted statement and plan context to the lock-wait diagnosis.

use super::{Category, CheckInfo, Finding, log_lock_waits, query_handle_of, t};
#[cfg(test)]
use crate::QueryStat;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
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

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> LockTimeDiagnosis<'static> {
    let policies = crate::engines::builtin_analysis_policies();
    let policy = policies.statements_for(source.engine());
    // Bind only the native reads whose admitted plans permit a versioning suggestion.
    let mut candidates = std::collections::BTreeSet::new();
    if (policy.read_versioning_disabled)(&scan.base().fields().settings) {
        let plans = crate::CheckEngines::Admitted(source.roster()).plans();
        let queries = source.wire().queries();
        for (position, query) in scan.application_queries() {
            if query.observed_wait_ms(WaitClass::Lock).is_some()
                && crate::analysis::config::row_versioning_candidate(&queries[position], Some(plans))
            {
                candidates.insert(position);
            }
        }
    }
    LockTimeDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        policies,
        Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), candidates),
        log_lock_waits,
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan))
}

#[cfg(test)]
mod tests;
