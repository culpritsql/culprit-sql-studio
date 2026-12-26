use super::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::SnapshotInput;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::StateSourceCoverage;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::serialization::{JsonSizeError, json_size};
use culprit_mssql::row::invalid_data;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionBudget, NativeReadContext};

pub(super) fn selected_target(request: &CollectionRequest, dataset: MssqlDataset) -> Result<&MssqlFact> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(selected)),
        input: Some(SnapshotInput::Target(target)),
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

/// A live frame has all rows admitted by its native read, even when the read itself stopped early.
/// A later archive projection may retain a subset but cannot repair a foreign point.
pub(super) fn selected_observation(
    context: NativeReadContext,
    coverage: StateSourceCoverage,
    scope: MssqlFact,
    points: impl ExactSizeIterator<Item = MssqlFact>,
) -> Result<FrozenObservation> {
    if points.len() != coverage.records as usize {
        return Err(invalid_data());
    }
    let description = super::operational::scoped_snapshot(context, coverage, scope)?;
    let SourceObservation::Snapshot { snapshot, header: None, scope: Some(EngineFact::Mssql(scope)) } =
        &description.observation
    else {
        return Err(invalid_data());
    };
    let selected = scope.selected_read(snapshot, &description)?;
    let records = points
        .map(|point| {
            if !selected.contains(&point) {
                return Err(invalid_data());
            }
            super::operational::native_sample(&description.source, point).map(TelemetryRecord::Operational)
        })
        .collect::<Result<_>>()?;
    Ok(FrozenObservation { description, records })
}

pub(super) fn bounded_observation(
    observation: FrozenObservation,
    budget: &CollectionBudget,
) -> Result<FrozenObservation> {
    json_size(&(&observation.description, &observation.records), budget.total_bytes as usize).map_err(|error| {
        match error {
            JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
            JsonSizeError::Serialization => invalid_data(),
        }
    })?;
    Ok(observation)
}
