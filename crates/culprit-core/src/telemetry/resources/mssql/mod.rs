use super::{
    CollectionDescription, SampleHistoryHeader, SourceObservation, TelemetryStream, managed_instance_history_matches,
};

mod managed_instance;
pub use managed_instance::*;
mod readable_member;
pub use readable_member::*;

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
