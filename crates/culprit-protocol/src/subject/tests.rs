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
