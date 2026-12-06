//! Publish native database and pool samples under the population that supplied their measurements.
use crate::telemetry::{DataIoAccounting, ResourceMeasurement};
use culprit_mssql::resources::history::ResourceHistorySample;

pub fn bind_resource_sample(sample: ResourceHistorySample) -> ResourceMeasurement {
    match sample {
        ResourceHistorySample::Database(sample) => super::database_resource_measurement(&sample),
        ResourceHistorySample::Pool(sample) => {
            let (at, metrics) = sample.into_parts();
            ResourceMeasurement {
                at,
                metrics,
                data_io_accounting: DataIoAccounting::Unknown,
                replica_id: None,
                replica_role: None,
            }
        }
    }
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

pub fn bind_resource_page(
    page: culprit_mssql::resources::history::ResourceHistoryPage,
) -> crate::telemetry::CollectionRead {
    use culprit_protocol::CollectionReadFields;
    match page {
        CollectionReadFields::Page { records, next_cursor } => CollectionReadFields::Page {
            records: records
                .into_iter()
                .map(bind_resource_sample)
                .map(crate::telemetry::TelemetryRecord::from)
                .collect(),
            next_cursor,
        },
        CollectionReadFields::Stopped(stop) => CollectionReadFields::Stopped(stop),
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
            if route.instance_system_health_supported == Some(false) {
                collections.retain(|collection| *collection != TelemetryCollection::DeadlockHistory);
            }
            CollectionResource { identity: route.identity, observed_at: route.observed_at, collections }
        })
        .collect::<Vec<_>>();
    request.validate_result(&resources)?;
    Ok(resources)
}
