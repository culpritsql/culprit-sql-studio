//! Qualify indexable lock-wait attribution with the admitted grammar and native timing source.

use crate::analysis::evidence::Requirement as Evidence;
use crate::{EngineAccess, Finding, QueryStat, signal_id};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};
use culprit_mysql_knowledge::checks::RowLockWaitsDiagnosis;

pub fn row_lock_waits_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse("row-lock-waits").expect("declared check ID"),
        title: t!("check.row_lock_waits.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.row_lock_waits.info.description"),
    })
}

check!(
    RowLockWaitsCheck: row_lock_waits_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(signal_id::ROW_LOCK_AVG), timed_files: false, complete: true
    }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> RowLockWaitsDiagnosis {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    // An ordinary read does not take these row locks, except when the session uses serializable isolation.
    let serializable = ["transaction_isolation", "tx_isolation"]
        .iter()
        .any(|name| snapshot.setting(name).is_some_and(|s| s.value.to_ascii_uppercase().contains("SERIALIZABLE")));
    let row_locks =
        |query: &QueryStat| serializable || !crate::sql::reads_only_for_grammar(&query.text, source.engine());
    let readings = crate::analysis::portable::application_query_positions(source)
        .into_iter()
        .filter_map(|position| {
            let query = &snapshot.queries()[position];
            if !row_locks(query) || crate::analysis::signals::lock_time_counts_the_run_in(snapshot, query, access) {
                return None;
            }
            let lock_ms = query
                .waits
                .iter()
                .filter(|wait| crate::waits::category_key(&wait.category) == "lock")
                .filter_map(|wait| wait.measured_wait_ms())
                .sum::<f64>();
            (lock_ms > 0.0).then_some((position, lock_ms))
        })
        .collect();
    RowLockWaitsDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), readings),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
pub(crate) fn row_lock_waits(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&RowLockWaitsCheck, snapshot)
}
