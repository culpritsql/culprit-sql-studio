//! Bind the admitted counter population to the portable operational-error diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_check_kit::Contributed;

use culprit_checks::operational_errors::OperationalErrorsDiagnosis;
use culprit_model::SnapshotBase;

check!(OperationalErrorsCheck: culprit_checks::operational_errors::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> OperationalErrorsDiagnosis {
    let origin = crate::analysis::portable::scan_origin(source, base);
    OperationalErrorsDiagnosis::bind(Contributed::new(origin, source.wire().counters().cloned().collect()))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
