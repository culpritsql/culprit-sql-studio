//! Bind admitted statement and plan context to the lock-wait diagnosis.

use super::{Category, CheckInfo, EngineAccess, Finding, QueryStat, log_lock_waits, query_handle_of, t};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::lock_time::{LockReading, LockTimeDiagnosis};
use culprit_model::waits::WaitClass;
use culprit_mysql_knowledge::failure_advice;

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

pub(crate) fn lock_time_counts_the_run_in(snapshot: &Snapshot, query: &QueryStat, engine: EngineAccess) -> bool {
    culprit_mysql_knowledge::lock_capture::lock_time_counts_the_run(
        &snapshot.settings,
        query,
        engine.profile().product(&snapshot.server.product),
    )
}

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> LockTimeDiagnosis {
    let snapshot = source.wire();
    let owner = source.engine();
    let access = EngineAccess::admitted(owner);
    let positions = crate::analysis::portable::application_query_positions(source);
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let versioned = crate::native_spec(owner).read_committed_snapshot_off(snapshot);
    let readings = positions
        .into_iter()
        .map(|position| {
            let query = &snapshot.queries()[position];
            let costs = query.costs.as_ref();
            let failure = failure_advice::classify(owner.spec(), costs.and_then(|costs| costs.top_error.as_deref()));
            let times_out =
                failure_advice::has_lock_timeout(failure, costs.and_then(|costs| costs.unfinished()), query.executions);
            (
                position,
                LockReading {
                    times_out,
                    counts_run: lock_time_counts_the_run_in(snapshot, query, access),
                    versioning_candidate: versioned
                        && crate::analysis::config::row_versioning_candidate(query, Some(plans)),
                },
            )
        })
        .collect();
    LockTimeDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), readings),
        log_lock_waits,
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests;
