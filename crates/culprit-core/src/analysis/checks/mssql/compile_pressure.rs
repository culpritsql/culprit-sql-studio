//! Register the SQL Server owner's compile pressure diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};
use culprit_mssql::pressure_checks::compile_pressure::CompilePressureDiagnosis;

const ID: &str = "compile-pressure";

pub fn compile_pressure_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compile_pressure.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compile_pressure.info.description"),
    })
}

check!(
    CompilePressureCheck: compile_pressure_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_model::resources::signal_id::COMPILES_PER_BATCH),
        timed_files: false,
        complete: false
    }],
);

pub(crate) fn bind() -> CompilePressureDiagnosis {
    CompilePressureDiagnosis::new(CheckId::parse(ID).expect("declared check ID"))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind())
}

#[cfg(test)]
pub(crate) fn compile_pressure(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&CompilePressureCheck, snapshot)
}
