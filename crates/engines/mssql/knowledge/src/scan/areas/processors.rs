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
    let result = read(&mut reader, probe.capabilities.supports_instance()).await;
    let result = crate::session::finish(&mut reader, result).await;
    crate::sources::read(coverage, &crate::sources::PROCESSOR_TOPOLOGY, result, || probe.grant_hint())
}
