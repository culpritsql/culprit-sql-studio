//! Bind page-latch measurements to their index positions and the native counter clock.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;
use culprit_model::SnapshotBase;

use culprit_mssql::pressure_checks::page_latch::{PageLatchDiagnosis, PageLatchReading};

check!(LastPageInsertCheck: culprit_mssql::pressure_checks::page_latch::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> PageLatchDiagnosis {
    let snapshot = source.wire();
    let readings = snapshot
        .indexes
        .iter()
        .enumerate()
        .filter_map(|(position, index)| {
            let contention = index.contention.as_ref()?;
            Some((position, PageLatchReading::from_contention(contention, &snapshot.taken_at)))
        })
        .collect();
    PageLatchDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), readings))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
