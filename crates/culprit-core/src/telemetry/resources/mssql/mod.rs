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
pub(crate) use managed_instance::{managed_instance_history, managed_instance_history_matches};
mod readable_member;
pub(crate) use readable_member::readable_resource_accepts;
pub use readable_member::{
    MSSQL_READABLE_RESOURCE_HISTORY_SOURCE, MssqlReadableResourceHistory, MssqlReadableResourceLimitation,
    readable_resource_observation,
};
