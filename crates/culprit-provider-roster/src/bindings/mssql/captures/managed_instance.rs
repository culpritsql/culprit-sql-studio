//! Bind the original MI history and charge the complete retained archive representation.

use super::MssqlFact;
use crate::mssql::telemetry::*;
use culprit_core::read_adapter::{FrozenBinding, FrozenObservation};
use culprit_model::error::Result;
use culprit_mssql::row::invalid_data;
use culprit_mssql::{
    read_sources::resources::MANAGED_INSTANCE_RESOURCES,
    resources::managed_instance::{ManagedInstanceHistoryFrame, bounded_budget, owns_target},
};
use culprit_protocol::{CollectionSubject, CollectionTarget, SourcePartition};

pub(crate) fn prepare_managed_instance_capture(
    request: &CollectionRequest,
) -> Result<FrozenBinding<ManagedInstanceHistoryFrame>> {
    request.validate()?;
    let CollectionSubject::Shared { resource } = &request.subject else { return Err(invalid_data()) };
    if request.collection() != TelemetryCollection::ResourceHistory
        || !owns_target(&CollectionTarget::Shared(resource.clone()))
    {
        return Err(invalid_data());
    }
    let mut bounded = request.clone();
    bounded.budget = bounded_budget(&request.budget);
    Ok(FrozenBinding::new(bounded, bind_frame))
}

fn bind_frame(frame: ManagedInstanceHistoryFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let description = CollectionDescription::of_read(
        CollectionTarget::Shared(frame.owner),
        SourcePartition::Target,
        MANAGED_INSTANCE_RESOURCES.id,
        SourceObservation::SampleHistory {
            header: frame.history.header(),
            scope: Some(MssqlFact::MssqlManagedInstanceResourcesScope(Box::new(frame.history)).into()),
        },
    );
    let records = frame.samples.into_iter().map(TelemetryRecord::from).collect::<Vec<_>>();
    super::selected_snapshot::bounded_observation(FrozenObservation { description, records }, &request.budget)
}
