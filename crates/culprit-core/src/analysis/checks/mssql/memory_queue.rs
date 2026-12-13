//! Bind measured waits and the original native memory queue point to the owner diagnosis.

use culprit_model::{
    engine_access::EngineAccess,
    finding::{Category, CheckInfo},
    t,
};

use crate::analysis::checks::pressure::*;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
pub(crate) use culprit_mssql::memory_queue::DECLARATION;
use culprit_mssql::memory_queue::MemoryQueueDiagnosis;

mod recorded;
const ID: &str = "memory-queue";

pub fn memory_queue_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.memory_queue.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.memory_queue.info.description"),
    })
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
    MemoryQueueDiagnosis::bind(
        crate::analysis::portable::application_queries(source, base),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), point),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
pub(crate) fn memory_queue(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&MemoryQueueCheck, snapshot)
}
