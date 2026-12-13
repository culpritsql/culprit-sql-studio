//! Bind admitted partition observations alongside the owner's portable catalog.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};
use culprit_postgres_knowledge::table_bloat::TableBloatDiagnosis;

pub use culprit_postgres_knowledge::table_bloat::DEAD_EXPLAINS_BLOAT;

pub(crate) const ID: &str = "table-bloat";

pub fn table_bloat_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.table_bloat.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.table_bloat.info.description"),
    })
}

check!(
    TableBloatCheck: table_bloat_info,
    kit = run,
    evidence = &[Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::Bloat)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> TableBloatDiagnosis {
    let partitions = crate::analysis::partition_tail::expiring_partitions(
        source.wire(),
        culprit_model::engine_access::EngineAccess::admitted(source.engine()),
    );
    TableBloatDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), partitions))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
