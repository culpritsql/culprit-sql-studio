use super::{EngineFact, MssqlFact};
use crate::telemetry::NativeDataset;
use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::plan::{JsonSizeError, json_size};
use culprit_mssql::row::invalid_data;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionBudget;

pub(super) fn selected_target(request: &CollectionRequest, dataset: MssqlDataset) -> Result<&MssqlFact> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(selected)),
        source: None,
        focus: None,
        target: Some(target),
        partition: None,
    } = &request.selection
    else {
        return Err(invalid_data());
    };
    let EngineFact::Mssql(fact) = target.as_ref() else { return Err(invalid_data()) };
    if *selected != dataset {
        return Err(invalid_data());
    }
    Ok(fact)
}

pub(super) fn bounded_observation(
    description: CollectionDescription,
    records: Vec<TelemetryRecord>,
    budget: &CollectionBudget,
) -> Result<FrozenObservation> {
    json_size(&(&description, &records), budget.total_bytes as usize).map_err(|error| match error {
        JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => invalid_data(),
    })?;
    Ok(FrozenObservation { description, records })
}
