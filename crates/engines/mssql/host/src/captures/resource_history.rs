//! Publish native database and pool samples under the population that supplied their measurements.
use culprit_core::telemetry::{NativeResourceReplicaRole, ResourceMeasurement};
use culprit_mssql::resources::history::{ResourceHistorySample, ResourceMeasurementFields};

pub(crate) fn bind_resource_measurement(fields: ResourceMeasurementFields) -> ResourceMeasurement {
    ResourceMeasurement {
        data_io_accounting: fields.data_io_accounting,
        at: fields.at,
        replica_id: fields.replica_id,
        replica_role: fields.replica_role.map(NativeResourceReplicaRole::MssqlDbResourceStats),
        metrics: fields.metrics,
    }
}

pub(super) fn bind_resource_sample(sample: ResourceHistorySample) -> ResourceMeasurement {
    bind_resource_measurement(sample.into_measurement_fields())
}

pub(super) fn bind_resource_header(
    header: culprit_mssql::resources::history::ResourceHistoryHeader,
) -> culprit_core::telemetry::CollectionDescription {
    use culprit_core::telemetry::{CollectionDescription, SourceObservation};
    use culprit_mssql::read_sources::resources::{POOL_RESOURCES, RESOURCES};
    use culprit_mssql::resources::history::ResourceHistoryInventory;
    let (source, observation) = match header.inventory {
        ResourceHistoryInventory::Database(history) => (RESOURCES.id, SourceObservation::retained_samples(history)),
        ResourceHistoryInventory::Pool(history) => (POOL_RESOURCES.id, SourceObservation::retained_samples(history)),
        ResourceHistoryInventory::Readable(history) => (
            culprit_mssql::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
            SourceObservation::engine_retained_samples(
                history.history.clone(),
                culprit_core::facts::MssqlFact::MssqlReadableResources(history),
            ),
        ),
    };
    CollectionDescription::of_read(header.target, culprit_protocol::SourcePartition::Target, source, observation)
}

pub(crate) fn bind_resource_discovery(
    request: &culprit_protocol::ResourceDiscoveryRequest,
    observed: Option<culprit_mssql::resources::DiscoveredResource>,
    registered: fn(&culprit_model::SharedResourceIdentity, i64) -> Vec<culprit_core::telemetry::TelemetryCollection>,
) -> culprit_model::error::Result<Vec<culprit_core::telemetry::CollectionResource>> {
    use culprit_core::telemetry::{CollectionResource, TelemetryCollection};
    let resources = observed
        .into_iter()
        .map(|route| {
            let collections = route
                .filter_collections(registered(&route.identity, route.engine_edition), |collection| {
                    *collection == TelemetryCollection::DeadlockHistory
                });
            CollectionResource { identity: route.identity, observed_at: route.observed_at, collections }
        })
        .collect::<Vec<_>>();
    request.validate_result(&resources)?;
    Ok(resources)
}
