//! Register the SQL Server owner's compile pressure diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;

use culprit_mssql::pressure_checks::compile_pressure::CompilePressureDiagnosis;

check!(
    CompilePressureCheck: culprit_mssql::pressure_checks::compile_pressure::DECLARATION,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_model::resources::signal_id::COMPILES_PER_BATCH),
        timed_files: false,
        complete: false
    }],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&CompilePressureDiagnosis)
}

#[cfg(test)]
pub(crate) fn compile_pressure(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&CompilePressureCheck, snapshot)
}
