//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::backup_retention_short as portable;
use culprit_model::{finding::CheckInfo, t};

pub fn backup_retention_short_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    portable::DECLARATION.info(
        engines.roster().engines(),
        t!("check.backup_retention_short.info.title"),
        t!("check.backup_retention_short.info.description"),
    )
}

check!(BackupRetentionShortCheck: backup_retention_short_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::BackupRetention)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
