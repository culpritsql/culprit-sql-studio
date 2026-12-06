use super::{
    CollectionDescription, SampleHistoryHeader, SourceObservation, TelemetryStream, managed_instance_history_matches,
};

mod managed_instance;
pub use managed_instance::{
    CapturedManagedInstanceResourceRead, MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS,
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS, MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS,
    MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceLayout,
    MssqlManagedInstanceResourceSample, RecordedManagedInstanceResourceRead, managed_instance_observation,
};
pub(crate) use managed_instance::{
    managed_instance_history, managed_instance_history_matches, validate_managed_instance_sample,
};
mod readable_member;
pub(crate) use readable_member::readable_resource_accepts;
pub use readable_member::{
    MSSQL_READABLE_RESOURCE_HISTORY_SOURCE, MssqlReadableResourceHistory, MssqlReadableResourceLimitation,
    readable_resource_observation,
};

pub(in crate::telemetry) fn mssql_managed_instance_snapshot_stream(
    source: &CollectionDescription,
) -> Option<(TelemetryStream, u32)> {
    match &source.observation {
        SourceObservation::SampleHistory {
            header: SampleHistoryHeader::BoundedSource { .. },
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        } if managed_instance_history_matches(history, source) => {
            Some((TelemetryStream::ResourceSamples, history.coverage.records))
        }
        _ => None,
    }
}

pub(in crate::telemetry) fn is_mssql_readable_resource_source(source: &CollectionDescription) -> bool {
    matches!(
        source.observation,
        SourceObservation::SampleHistory {
            header: SampleHistoryHeader::Retained(_),
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlReadableResources(_))),
        }
    )
}
