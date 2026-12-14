//! Register the SQL Server owner's compile pressure diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_mssql::pressure_checks::compile_pressure::CompilePressureDiagnosis;

check!(CompilePressureCheck: culprit_mssql::pressure_checks::compile_pressure::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&CompilePressureDiagnosis)
}

#[cfg(test)]
pub(crate) fn compile_pressure(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&CompilePressureCheck, snapshot)
}
