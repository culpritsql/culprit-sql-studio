//! Bind admitted partition observations alongside the owner's portable catalog.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_model::finding::CheckInfo;
use culprit_model::{SnapshotBase, t};
use culprit_postgres_knowledge::table_bloat::TableBloatDiagnosis;

pub fn table_bloat_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::table_bloat::DECLARATION.info(
        engines.roster().engines(),
        t!("check.table_bloat.info.title"),
        t!("check.table_bloat.info.description"),
    )
}

check!(
    TableBloatCheck: table_bloat_info,
    kit = run,
    evidence = &[Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::Bloat)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> TableBloatDiagnosis {
    let partitions = match crate::analysis::partition_tail::policy(source.engine()) {
        Some(PartitionPolicy::TableBloat(bounds)) => bounds.expiring(base),
        _ => Vec::new(),
    };
    TableBloatDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), partitions))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
