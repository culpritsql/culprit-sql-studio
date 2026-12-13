//! Bind page-latch measurements to their index positions and the native counter clock.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{counter_days_since, counter_rate_per_day_since};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{SnapshotBase, t};
use culprit_mssql::pressure_checks::page_latch::{PageLatchDiagnosis, PageLatchReading};

const ID: &str = "last-page-insert";

pub fn last_page_insert_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.last_page_insert.info.title"),
        category: Category::Indexes,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.last_page_insert.info.description"),
    })
}

check!(
    LastPageInsertCheck: last_page_insert_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Source(crate::source_id::INDEX_CONTENTION)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> PageLatchDiagnosis {
    let snapshot = source.wire();
    let readings = snapshot
        .indexes
        .iter()
        .enumerate()
        .filter_map(|(position, index)| {
            let contention = index.contention.as_ref()?;
            Some((
                position,
                PageLatchReading {
                    page_latch_waits: contention.page_latch_waits,
                    page_latch_wait_ms: contention.page_latch_wait_ms,
                    leaf_inserts: contention.leaf_inserts,
                    sequential_key: contention.sequential_key,
                    optimize_for_sequential_key: contention.optimize_for_sequential_key,
                    counted_days: counter_days_since(snapshot, &contention.reset),
                    daily_wait_ms: counter_rate_per_day_since(
                        snapshot,
                        contention.page_latch_wait_ms,
                        &contention.reset,
                    ),
                },
            ))
        })
        .collect();
    PageLatchDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), readings))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
