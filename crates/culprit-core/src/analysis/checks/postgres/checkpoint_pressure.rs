//! Register the PostgreSQL owner's checkpoint diagnosis and retain the acquisition assessment.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_postgres_knowledge::checkpoint_pressure::CheckpointPressureDiagnosis;

pub fn checkpoint_pressure_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::checkpoint_pressure::DECLARATION.info(
        engines.roster().engines(),
        t!("check.checkpoint_pressure.info.title"),
        t!("check.checkpoint_pressure.info.description"),
    )
}

check!(
    CheckpointPressureCheck: checkpoint_pressure_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_model::resources::signal_id::CHECKPOINTS_REQUESTED),
        timed_files: false,
        complete: true
    }],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&CheckpointPressureDiagnosis)
}

#[cfg(test)]
pub(crate) fn checkpoint_pressure(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let slots = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&slots).unwrap();
    run(&crate::analysis::checks::context::CheckContext::new(source, &scan).unwrap()).unwrap()
}
