//! Bind the original MI history and charge the complete retained archive representation.

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::resources::managed_instance::{ManagedInstanceHistoryFrame, bounded_budget, owns_target};
use culprit_mssql::row::invalid_data;
use culprit_protocol::{CollectionSubject, CollectionTarget, SourcePartition};

pub fn bind_managed_instance_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = ManagedInstanceHistoryFrame, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<ManagedInstanceHistoryFrame, W>>> {
    request.validate()?;
    let CollectionSubject::Shared { resource } = &request.subject else { return Err(invalid_data()) };
    if request.collection() != TelemetryCollection::ResourceHistory
        || !owns_target(&CollectionTarget::Shared(resource.clone()))
    {
        return Err(invalid_data());
    }
    let mut bounded = request.clone();
    bounded.budget = bounded_budget(&request.budget);
    FrozenSource::new(BoundFrozenReader::new(reader, bind_frame, work), &bounded)
}

fn bind_frame(frame: ManagedInstanceHistoryFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let description = CollectionDescription {
        target: CollectionTarget::Shared(frame.owner),
        source: MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE.into(),
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: managed_instance_observation(frame.history),
    };
    let records = frame.samples.into_iter().map(TelemetryRecord::from).collect::<Vec<_>>();
    super::selected_snapshot::bounded_observation(description, records, &request.budget)
}
