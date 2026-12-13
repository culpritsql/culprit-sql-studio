//! Open and settle the shared processor topology observation.

use crate::resources::processor::Topology;
use culprit_model::Coverage;
use culprit_protocol::CollectionBudget;

use crate::resources::reads::processors::*;

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Option<Topology> {
    let mut reader = sessions.open(CollectionBudget::default());
    let result = read(&mut reader, crate::instance::supports_profile(probe.engine_edition, probe.major)).await;
    let result = crate::session::finish(&mut reader, result).await;
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    coverage.read(&crate::sources::PROCESSOR_TOPOLOGY, result)
}
