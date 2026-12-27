use super::*;
use crate::{
    read_sources::resources::MANAGED_INSTANCE_RESOURCES, resources::readable_history::tests::valid_history,
    test_support::managed_instance::layout,
};
use culprit_model::{
    DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
};

/// The service had no rows for this hour, and nobody could name the instance that answered.
fn managed_history() -> MssqlManagedInstanceResourceHistory {
    MssqlManagedInstanceResourceHistory {
        from: "2026-01-01T00:00:00Z".into(),
        until: "2026-01-01T01:00:00Z".into(),
        native_engine_edition: 8,
        observed_at: "2026-01-01T01:00:05Z".into(),
        current_reader: None,
        coverage: StateSourceCoverage::not_applicable(MANAGED_INSTANCE_RESOURCES.id.into()),
        native_rows: 0,
        layout: layout(),
    }
}

#[test]
fn a_history_of_an_instance_belongs_to_the_service_and_not_to_one_member() {
    let history = managed_history();
    let instance = CollectionTarget::Shared(SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("instance"),
        native: NativeIdentity::new("instance"),
    });
    let accepts = |target: &CollectionTarget, partition: &SourcePartition, source: &str| {
        SampleProof::matches_source(&history, target, partition, &SourceContinuity::Unverified, source)
    };
    let own = MANAGED_INSTANCE_RESOURCES.id;
    assert!(accepts(&instance, &SourcePartition::Target, own));
    assert!(!accepts(&instance, &SourcePartition::Target, "another read"));
    assert!(!accepts(&instance, &SourcePartition::InstanceLocal { member: None, epoch: None }, own));
    let database = DatabaseIdentity::server(crate::ID, "shop", "db.example.test", 1433, None).into();
    assert!(!accepts(&database, &SourcePartition::Target, own));
}

/// The server keeps about an hour. A window that reaches further back, or past the last sample, isn't covered.
#[test]
fn a_replicas_history_covers_a_request_only_if_it_kept_all_of_it() {
    let covers = |history: &MssqlReadableResourceHistory| SampleProof::covers_request(history);
    let mut whole = valid_history();
    assert!(!covers(&whole), "the last sample is older than the end of the request");
    whole.history.available_until = Some(whole.history.until.clone());
    assert!(covers(&whole));
    let mut late = whole.clone();
    late.history.available_from = Some("2026-01-01T00:00:15Z".into());
    assert!(!covers(&late), "the first quarter of a minute is gone");
    let CollectionTarget::Database(database) = &mut whole.current_reader.target else { unreachable!() };
    database.incarnation = None;
    assert!(!covers(&whole), "nobody knows which database this was");
}
