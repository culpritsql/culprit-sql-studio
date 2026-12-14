//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::public_endpoint as portable;
use culprit_model::{finding::CheckInfo, t};

pub fn public_endpoint_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    portable::DECLARATION.info(
        engines.roster().engines(),
        t!("check.public_endpoint.info.title"),
        t!("check.public_endpoint.info.description"),
    )
}

check!(PublicEndpointCheck: public_endpoint_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::PublicEndpoint)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
