//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::unencrypted_connections as portable;
use culprit_model::{finding::CheckInfo, t};

pub fn unencrypted_connections_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    portable::DECLARATION.info(
        engines.roster().engines(),
        t!("check.unencrypted_connections.info.title"),
        t!("check.unencrypted_connections.info.description"),
    )
}

check!(UnencryptedConnectionsCheck: unencrypted_connections_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::TransportEncryption)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
