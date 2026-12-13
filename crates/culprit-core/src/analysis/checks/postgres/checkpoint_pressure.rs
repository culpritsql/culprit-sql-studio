//! Register the PostgreSQL owner's checkpoint diagnosis and retain the acquisition assessment.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};
use culprit_postgres_knowledge::checkpoint_pressure::CheckpointPressureDiagnosis;

const ID: &str = "checkpoint-pressure";

pub(crate) static CHECKPOINT_DIAGNOSIS: std::sync::LazyLock<CheckpointPressureDiagnosis> =
    std::sync::LazyLock::new(|| CheckpointPressureDiagnosis::new(CheckId::parse(ID).expect("declared check ID")));

pub fn checkpoint_pressure_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.checkpoint_pressure.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.checkpoint_pressure.info.description"),
    })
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

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&*CHECKPOINT_DIAGNOSIS])?
        .into_iter()
        .map(Finding::from)
        .collect())
}

#[cfg(test)]
pub(crate) fn checkpoint_pressure(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let slots = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&slots).unwrap();
    run(source, &scan).unwrap()
}
