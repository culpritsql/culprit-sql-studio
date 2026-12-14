//! Bind measured waits and the original native memory queue point to the owner diagnosis.

use crate::analysis::checks::context::CheckContext;
use culprit_model::{engine_access::EngineAccess, finding::CheckInfo, t};

use crate::analysis::checks::pressure::*;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_mssql::memory_queue::MemoryQueueDiagnosis;

mod recorded;

pub fn memory_queue_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::memory_queue::DECLARATION.info(
        engines.roster().engines(),
        t!("check.memory_queue.info.title"),
        t!("check.memory_queue.info.description"),
    )
}

check!(
    MemoryQueueCheck: memory_queue_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_model::resources::signal_id::MEMORY_GRANTS_PENDING),
        timed_files: false,
        complete: true
    }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> MemoryQueueDiagnosis {
    let point = recorded::qualified(source.wire(), EngineAccess::admitted(source.engine()));
    MemoryQueueDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), point))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
pub(crate) fn memory_queue(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&MemoryQueueCheck, snapshot)
}
