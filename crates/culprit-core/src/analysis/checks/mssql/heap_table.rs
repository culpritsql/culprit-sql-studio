//! Bind the qualified counter window to the SQL Server owner's heap diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::{counter_days_for_rate, counters_measure_a_day_in};
use culprit_check_kit::evidence::requirements::TableMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId, SnapshotBase, t};
use culprit_mssql::heap_table::{HeapCounterWindow, HeapTableDiagnosis};

const ID: &str = "heap-table";

pub fn heap_table_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.heap_table.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![Capability::TableStats],
        description: t!("check.heap_table.info.description"),
    })
}

check!(
    HeapTableCheck: heap_table_info,
    kit = run,
    evidence = &[Evidence::Tables(TableMeasure::Heap)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> HeapTableDiagnosis {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let rate_days = counter_days_for_rate(snapshot);
    let window = HeapCounterWindow {
        counted: crate::analysis::support::counter_period_in(snapshot, access),
        rate_days,
        describe_rate: rate_days.is_some_and(|days| counters_measure_a_day_in(snapshot, days, access.profile())),
    };
    HeapTableDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), window),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}
