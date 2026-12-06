//! Publish native database and pool samples under the population that supplied their measurements.
use crate::telemetry::{NativeResourceReplicaRole, ResourceMeasurement};
use culprit_mssql::resources::history::{ResourceHistorySample, ResourceMeasurementFields};

pub(super) fn wrap_resource_measurement(fields: ResourceMeasurementFields) -> ResourceMeasurement {
    ResourceMeasurement {
        data_io_accounting: fields.data_io_accounting,
        at: fields.at,
        replica_id: fields.replica_id,
        replica_role: fields.replica_role.map(NativeResourceReplicaRole::MssqlDbResourceStats),
        metrics: fields.metrics,
    }
}

pub fn bind_resource_sample(sample: ResourceHistorySample) -> ResourceMeasurement {
    wrap_resource_measurement(sample.into_measurement_fields())
}

pub fn bind_resource_header(
    header: culprit_mssql::resources::history::ResourceHistoryHeader,
) -> crate::telemetry::CollectionDescription {
    use crate::telemetry::{CollectionDescription, SourceObservation, readable_resource_observation};
    use culprit_mssql::read_sources::resources::{POOL_RESOURCES, RESOURCES};
    use culprit_mssql::resources::history::ResourceHistoryInventory;
    let (source, observation) = match header.inventory {
        ResourceHistoryInventory::Database(history) => (RESOURCES.id, SourceObservation::retained_samples(history)),
        ResourceHistoryInventory::Pool(history) => (POOL_RESOURCES.id, SourceObservation::retained_samples(history)),
        ResourceHistoryInventory::Readable(history) => (
            culprit_mssql::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
            readable_resource_observation(*history),
        ),
    };
    CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: header.target,
        source: source.into(),
        observation,
        continuity: culprit_model::time::SourceContinuity::Unverified,
    }
}

pub fn bind_resource_discovery(
    request: &crate::telemetry::ResourceDiscoveryRequest,
    observed: Option<culprit_mssql::resources::DiscoveredResource>,
    registered: fn(&culprit_model::SharedResourceIdentity, i64) -> Vec<crate::telemetry::TelemetryCollection>,
) -> crate::Result<Vec<crate::telemetry::CollectionResource>> {
    use crate::telemetry::{CollectionResource, TelemetryCollection};
    let resources = observed
        .into_iter()
        .map(|route| {
            let mut collections = registered(&route.identity, route.engine_edition);
            if !route.supports_deadlock_history() {
                collections.retain(|collection| *collection != TelemetryCollection::DeadlockHistory);
            }
            CollectionResource { identity: route.identity, observed_at: route.observed_at, collections }
        })
        .collect::<Vec<_>>();
    request.validate_result(&resources)?;
    Ok(resources)
}
