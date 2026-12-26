//! Bind one original Query Store population to the two compiler diagnoses.

use crate::analysis::checks::context::CheckContext;
use crate::{Finding, ResolvedSnapshot};
use culprit_check_kit::Scan;

#[cfg(test)]
use culprit_model::t;
use culprit_mssql::pressure_checks::{
    compilation_policy::CompilationPolicyDiagnosis, compilation_queue::CompilationQueueDiagnosis, compilations,
};

check!(CompilationPolicyCheck: culprit_mssql::pressure_checks::compilation_policy::DECLARATION, kit = run);

pub(crate) fn bind<'a>(
    source: ResolvedSnapshot<'a>,
    scan: &Scan<'a>,
) -> (CompilationQueueDiagnosis<'a>, CompilationPolicyDiagnosis<'a>) {
    let snapshot = source.wire();
    compilations::bind(
        crate::analysis::portable::scan_origin(source, scan.base()),
        culprit_mssql::facts::scan::query_compilation(snapshot),
        &snapshot.database_identity(),
        scan,
        culprit_model::CheckEngines::Admitted(source.roster()).plans(),
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&context.compilation().1)
}

#[cfg(test)]
pub(crate) mod tests;
