//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::audit_disabled as portable;
use culprit_model::{finding::CheckInfo, t};

pub fn audit_disabled_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    portable::DECLARATION.info(
        engines.roster().engines(),
        t!("check.audit_disabled.info.title"),
        t!("check.audit_disabled.info.description"),
    )
}

check!(AuditDisabledCheck: audit_disabled_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::Auditing)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
