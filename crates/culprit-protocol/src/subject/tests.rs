use super::*;
use culprit_model::NativeIdentity;

const ENGINE: EngineId = EngineId::from_static("fixture-first");
const OTHER_ENGINE: EngineId = EngineId::from_static("fixture-second");

fn resource(kind: SharedResourceKind, namespace: &str) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: ENGINE,
        kind,
        namespace: NativeIdentity::new(namespace),
        native: NativeIdentity::new("native-resource").qualified("generation", "first"),
    }
}

#[test]
fn native_resource_identity_keeps_namespace_kind_engine_and_generation() {
    let pool = resource(SharedResourceKind::Pool, "instance-a");
    let original = pool.telemetry_id().unwrap();
    assert_ne!(original, resource(SharedResourceKind::Pool, "instance-b").telemetry_id().unwrap());
    assert_ne!(original, resource(SharedResourceKind::Node, "instance-a").telemetry_id().unwrap());
    let mut changed = pool.clone();
    changed.engine = OTHER_ENGINE;
    assert_ne!(original, changed.telemetry_id().unwrap());
    changed = pool;
    changed.native = changed.native.qualified("generation", "recreated");
    assert_ne!(original, changed.telemetry_id().unwrap());
}

#[test]
fn target_matching_requires_qualified_resource_identity_and_preserves_a_native_rename() {
    let database = DatabaseIdentity::server(ENGINE, "app", "first.invalid", 1000, None);
    let renamed = DatabaseIdentity::server(ENGINE, "renamed", "other.invalid", 1000, None);
    assert!(!CollectionTarget::Database(database.clone()).same_resource(&renamed.clone().into()));

    let mut original = database;
    let mut alias = renamed;
    original.incarnation = Some("native-42".into());
    alias.incarnation = original.incarnation.clone();
    let target = CollectionTarget::Database(original);
    assert!(target.same_resource(&alias.clone().into()));
    alias.engine = OTHER_ENGINE;
    assert!(!target.same_resource(&alias.into()));

    let unknown = CollectionTarget::Shared(resource(SharedResourceKind::Pool, ""));
    assert!(unknown.telemetry_id().is_err());
    assert!(!unknown.same_resource(&unknown));
}

#[test]
fn shared_resources_never_provide_an_invented_database_context() {
    let target = CollectionTarget::Shared(resource(SharedResourceKind::Pool, "instance"));
    assert!(target.is_valid());
    assert!(target.database().is_none());
    assert_eq!(target.engine(), ENGINE);
    let database = DatabaseIdentity::server(OTHER_ENGINE, "app", "fixture.invalid", 5432, None);
    let id = crate::scoped_id("database-resource-v1", &database, "", &()).unwrap();
    let target = CollectionTarget::Database(database);
    assert_eq!(target.telemetry_id().unwrap(), id);
    assert_eq!(target.database().unwrap().database, "app");
}

#[test]
fn missing_native_scope_cannot_enter_resource_identity_or_trusted_collection() {
    let mut resource = resource(SharedResourceKind::Cluster, "");
    assert!(!resource.is_valid());
    assert!(resource.telemetry_id().is_err());
    resource.namespace = NativeIdentity::new("cluster");
    resource.native = NativeIdentity::new("");
    assert!(!CollectionTarget::Shared(resource).is_valid());
}

#[test]
fn incident_selectors_validate_sha256_on_decode_and_match_only_the_original_route() {
    use crate::IncidentDatabaseSelector;
    let database = DatabaseIdentity::server(ENGINE, "example", "host", 9042, None);
    let route = IncidentDatabaseSelector::from_route(&database).unwrap();
    let wire = serde_json::to_value(&route).unwrap();
    assert_eq!(wire.as_str(), Some(route.key()));
    assert_eq!(serde_json::from_value::<IncidentDatabaseSelector>(wire).unwrap(), route);
    for invalid in ["short".to_string(), "F".repeat(64), "z".repeat(64)] {
        assert!(IncidentDatabaseSelector::from_key(&invalid).is_err());
        assert!(serde_json::from_value::<IncidentDatabaseSelector>(invalid.into()).is_err());
    }
    let mut renamed = database.clone();
    renamed.database = "other".into();
    let mut recreated = database;
    recreated.incarnation = Some("new-source".into());
    let selector = Some(route);
    let matches = |target| IncidentDatabaseSelector::matches_target(&selector, &target);
    assert!(matches(CollectionTarget::Database(recreated)));
    assert!(!matches(CollectionTarget::Database(renamed)));
    assert!(!matches(CollectionTarget::Shared(resource(SharedResourceKind::Pool, "one"))));
}

#[test]
fn shared_member_epoch_requires_the_exact_owner_and_a_valid_native_generation() {
    let owner = resource(SharedResourceKind::Instance, "instance-a");
    let local = |member: SharedResourceIdentity, epoch: Option<&str>| SourcePartition::InstanceLocal {
        member: Some(member),
        epoch: epoch.map(str::to_owned),
    };
    let partition = local(owner.clone(), Some("native-generation"));
    assert_eq!(partition.epoch_for_member(&owner), Some("native-generation"));
    for other in
        [resource(SharedResourceKind::Instance, "instance-b"), resource(SharedResourceKind::Node, "instance-a")]
    {
        assert_eq!(partition.epoch_for_member(&other), None);
    }
    for epoch in [None, Some(""), Some("contains\na control")] {
        assert_eq!(local(owner.clone(), epoch).epoch_for_member(&owner), None);
    }
    let pool = resource(SharedResourceKind::Pool, "instance-a");
    assert_eq!(local(pool.clone(), Some("native-generation")).epoch_for_member(&pool), None);
    assert_eq!(SourcePartition::Target.epoch_for_member(&owner), None);
}
