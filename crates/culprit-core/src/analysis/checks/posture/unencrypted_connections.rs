//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::unencrypted_connections as portable;

check!(UnencryptedConnectionsCheck: portable::DECLARATION, kit = run, evidence = &[Evidence::Posture(PostureMeasure::TransportEncryption)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
