//! Bind admitted partition observations alongside the owner's portable catalog.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_model::SnapshotBase;

use culprit_postgres_knowledge::table_bloat::TableBloatDiagnosis;

check!(TableBloatCheck: culprit_postgres_knowledge::table_bloat::DECLARATION, kit = run);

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
