use super::{CollectionDescription, SourceObservation};

mod managed_instance;
pub(crate) use managed_instance::managed_instance_history_matches;
pub use managed_instance::{
    CapturedManagedInstanceResourceRead, MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, RecordedManagedInstanceResourceRead,
    managed_instance_observation,
};
mod readable_member;
pub(crate) use readable_member::readable_resource_accepts;
pub use readable_member::readable_resource_observation;
