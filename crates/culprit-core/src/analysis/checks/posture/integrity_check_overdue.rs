//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::integrity_check_overdue as portable;
use culprit_model::{finding::CheckInfo, t};

pub fn integrity_check_overdue_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    portable::DECLARATION.info(
        engines.roster().engines(),
        t!("check.integrity_check_overdue.info.title"),
        t!("check.integrity_check_overdue.info.description"),
    )
}

check!(IntegrityCheckOverdueCheck: integrity_check_overdue_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::IntegrityCheck)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
