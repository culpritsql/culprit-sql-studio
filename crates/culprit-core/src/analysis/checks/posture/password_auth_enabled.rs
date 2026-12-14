//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::password_auth_enabled as portable;
use culprit_model::{finding::CheckInfo, t};

pub fn password_auth_enabled_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    portable::DECLARATION.info(
        engines.roster().engines(),
        t!("check.password_auth_enabled.info.title"),
        t!("check.password_auth_enabled.info.description"),
    )
}

check!(PasswordAuthEnabledCheck: password_auth_enabled_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::PasswordAuth)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
