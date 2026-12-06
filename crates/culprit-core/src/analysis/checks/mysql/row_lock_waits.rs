//! Qualify indexable lock-wait attribution with the admitted grammar and native timing source.

use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, signal_id};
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
    let owner = source.engine();
    let read_only = crate::analysis::portable::application_query_positions(source)
        .into_iter()
        .map(|position| (position, crate::sql::reads_only_for_grammar(&source.wire().queries()[position].text, owner)))
        .collect();
    RowLockWaitsDiagnosis::bind(
        Contributed::new(crate::analysis::portable::scan_origin(source, base), read_only),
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
