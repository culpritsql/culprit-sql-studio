use super::{CollectionDescription, SourceObservation};

mod managed_instance;
pub use managed_instance::{
    CapturedManagedInstanceResourceRead, MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, RecordedManagedInstanceResourceRead,
    managed_instance_observation,
};
mod readable_member;
pub use readable_member::readable_resource_observation;

#[cfg(test)]
fn assert_history_binding(source: &CollectionDescription, expected: bool) {
    let SourceObservation::SampleHistory { header, scope: Some(crate::facts::EngineFact::Mssql(fact)) } =
        &source.observation
    else {
        panic!("expected an owner-scoped sample history");
    };
    assert!(header.is_valid());
    assert_eq!(source.observation.range().is_ok(), expected);
    assert_eq!(source.observation.native_coverage_state().is_ok(), expected);
    // Mutating the header leaves the member identity intact. Admission also checks the native history.
    assert!(source.is_partition_qualified());
    assert_eq!(source.partition_is_consistent(), expected);
    let completed = source.completed(crate::telemetry::SourceCompletion::Verified);
    if expected {
        assert_eq!(completed.unwrap().as_ref(), Some(source));
    } else {
        assert!(completed.is_err());
    }
    assert_eq!(fact.published_history(header).is_some(), expected);
}
