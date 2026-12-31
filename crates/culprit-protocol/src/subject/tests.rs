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
fn a_server_has_a_selector_of_its_own_and_an_unseen_database_has_none() {
    use crate::IncidentDatabaseSelector;
    let of = |target: &CollectionTarget| IncidentDatabaseSelector::of(target).unwrap();
    let target = CollectionTarget::Shared(resource(SharedResourceKind::Instance, "one"));
    let selector = of(&target);
    assert!(selector.is_some());
    assert!(IncidentDatabaseSelector::matches_target(&selector, &target));
    assert!(!IncidentDatabaseSelector::matches_target(&None, &target), "it would be lost for whoever looks it up");
    for other in [resource(SharedResourceKind::Node, "one"), resource(SharedResourceKind::Instance, "two")] {
        assert_ne!(of(&CollectionTarget::Shared(other)), selector);
    }
    let unseen = ConfiguredConnectionIdentity::new("fleet", &"a".repeat(64), "shop", ENGINE).unwrap();
    assert_eq!(of(&CollectionTarget::ConfiguredConnection(unseen)), None);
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
    assert_eq!(local(pool.clone(), Some("native-generation")).epoch_for_member(&pool), Some("native-generation"));
    let cluster = resource(SharedResourceKind::Cluster, "instance-a");
    assert_eq!(local(cluster.clone(), Some("native-generation")).epoch_for_member(&cluster), None);
    assert_eq!(SourcePartition::Target.epoch_for_member(&owner), None);
}

#[test]
fn the_process_of_a_pool_serves_what_the_pool_owns_and_no_database() {
    let pool = resource(SharedResourceKind::Pool, "instance-a");
    let process =
        SourcePartition::InstanceLocal { member: Some(pool.clone()), epoch: Some("native-generation".into()) };
    assert!(process.is_qualified_for(&CollectionTarget::Shared(pool.clone())));
    let database = DatabaseIdentity::server(ENGINE, "app", "fixture.invalid", 1000, None);
    for other in [
        CollectionTarget::Shared(resource(SharedResourceKind::Pool, "instance-b")),
        CollectionTarget::Shared(resource(SharedResourceKind::Instance, "instance-a")),
        database.clone().into(),
    ] {
        assert!(!process.is_valid_for(&other), "{other:?}");
    }
    let mut server = resource(SharedResourceKind::Instance, "instance-a");
    let serves = |member: &SharedResourceIdentity| {
        SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: None }
            .is_valid_for(&database.clone().into())
    };
    assert!(serves(&server));
    server.engine = OTHER_ENGINE;
    assert!(!serves(&server));
}

#[test]
fn a_read_names_the_server_then_its_start_time_then_the_role_it_lacks() {
    let owner = resource(SharedResourceKind::Instance, "instance-a");
    let local = |member: Option<&SharedResourceIdentity>, epoch: Option<&str>| SourcePartition::InstanceLocal {
        member: member.cloned(),
        epoch: epoch.map(str::to_owned),
    };
    let complete = local(Some(&owner), Some("generation"));
    for (partition, part) in [
        (local(None, None), Some(MissingIdentity::Member)),
        (local(Some(&owner), None), Some(MissingIdentity::Epoch)),
        (local(None, Some("generation")), Some(MissingIdentity::Member)),
        (SourcePartition::Target, Some(MissingIdentity::Member)),
        (complete.clone(), None),
    ] {
        assert_eq!(partition.missing_part(), part, "{partition:?}");
        // A declared target namespace carries continuity without naming a process.
        let gap = part.filter(|_| partition != SourcePartition::Target);
        assert_eq!(partition.continuity_gap(), gap, "{partition:?}");
    }

    let database = DatabaseIdentity::server(ENGINE, "app", "fixture.invalid", 1000, None);
    let context = |target: CollectionTarget, database_writable| NativeReadContext {
        target,
        partition: complete.clone(),
        database_writable,
        observed_from: "2026-01-01T00:00:00Z".into(),
        observed_until: "2026-01-01T00:00:01Z".into(),
    };
    assert_eq!(context(database.clone().into(), None).missing_part(), Some(MissingIdentity::Role));
    assert_eq!(context(database.into(), Some(false)).missing_part(), None);
    let shared = CollectionTarget::Shared(resource(SharedResourceKind::Pool, "instance-a"));
    assert_eq!(context(shared, None).missing_part(), None, "a shared resource has no role of its own");
}

/// Whoever asks has to find the same server again. Once it has answered, its name alone says whose answer that is.
#[test]
fn a_question_needs_a_server_with_a_name_a_role_and_its_start_or_the_word_that_it_hides_it() {
    let answer = culprit_model::UnplacedAnswer::new("start", None).needs("the right");
    let hidden = HiddenStart { answer, ran_since: None };
    let on = |named: bool, epoch: Option<&str>| SourcePartition::InstanceLocal {
        member: named.then(|| resource(SharedResourceKind::Instance, "instance-a")),
        epoch: epoch.map(str::to_owned),
    };
    let (run, writes) = (Some("run"), Some(true));
    for (partition, database_writable, hidden_start, can_be_asked, has_owner) in [
        (on(true, run), writes, None, true, true),
        (on(true, None), writes, Some(&hidden), true, true),
        (on(true, None), writes, None, false, true),
        (on(true, run), None, None, false, true),
        (on(false, run), writes, Some(&hidden), false, false),
        (SourcePartition::Target, writes, None, false, false),
    ] {
        let read = NativeReadContext {
            target: DatabaseIdentity::server(ENGINE, "app", "fixture.invalid", 1000, None).into(),
            partition,
            database_writable,
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        };
        assert!(read.is_valid());
        assert_eq!(
            (read.can_be_asked(true, hidden_start), read.has_local_owner()),
            (can_be_asked, has_owner),
            "{read:?}"
        );
    }
}

#[test]
fn a_node_of_a_cluster_that_writes_everywhere_names_itself_without_a_role() {
    let database = DatabaseIdentity::server(ENGINE, "app", "fixture.invalid", 1000, None);
    let read = |kind, database_writable, epoch: Option<&str>| NativeReadContext {
        target: database.clone().into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(resource(kind, "cluster")),
            epoch: epoch.map(str::to_owned),
        },
        database_writable,
        observed_from: "2026-01-01T00:00:00Z".into(),
        observed_until: "2026-01-01T00:00:01Z".into(),
    };
    let (node, instance) = (SharedResourceKind::Node, SharedResourceKind::Instance);
    let started = Some("start");
    // Only the engine knows whether a role is missing here or there is none.
    for (kind, role, epoch, named, asked) in [
        (node, None, started, [false, true], [false, true]),
        (node, None, None, [false, false], [false, false]),
        (node, Some(true), started, [false, false], [true, true]),
        (instance, Some(true), started, [true, false], [true, true]),
        (instance, Some(false), started, [true, false], [true, true]),
        (instance, None, started, [false, false], [false, true]),
    ] {
        let read = read(kind, role, epoch);
        assert_eq!([true, false].map(|has_role| read.names_its_server(has_role)), named, "{kind:?} {role:?} {epoch:?}");
        let can_be_asked = [true, false].map(|have_role| read.can_be_asked(have_role, None));
        assert_eq!(can_be_asked, asked, "{kind:?} {role:?} {epoch:?}");
    }

    let first = read(node, None, started);
    let mut end = first.clone();
    end.observed_until = "2026-01-01T00:00:02Z".into();
    assert!(end.ends_read(&first) && !end.completes_read(&first));
    assert!(!first.ends_read(&end), "a read doesn't end before its last answer");
    end.database_writable = Some(true);
    assert!(!end.ends_read(&first), "the role came up during the read");
    let restarted = read(node, None, Some("another start"));
    assert!(!restarted.ends_read(&first));
}

#[test]
fn shared_requests_require_the_exact_native_resource_and_cannot_fall_back_to_the_connection_database() {
    let pool = |namespace: &str| SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Pool,
        namespace: culprit_model::identity::NativeIdentity::new(namespace),
        native: culprit_model::identity::NativeIdentity::new("pool"),
    };
    let wanted = pool("server-one");
    let subject = super::CollectionSubject::Shared { resource: wanted.clone() };
    let matching = CollectionTarget::Shared(wanted);
    assert!(subject.accepts(&matching));
    assert_eq!(subject.assignment_key("connection-a").unwrap(), subject.assignment_key("connection-b").unwrap());
    assert!(!subject.accepts(&CollectionTarget::Shared(pool("server-two"))));
    let database =
        CollectionTarget::Database(DatabaseIdentity::server(ENGINE, "member", "fixture.invalid", 1433, None));
    assert!(!subject.accepts(&database));
    assert!(!super::CollectionSubject::Database.accepts(&matching));
    assert!(subject.require_database().is_err());
    let changed = super::CollectionSubject::Shared { resource: pool("server-two") };
    assert_ne!(subject.assignment_key("connection-a").unwrap(), changed.assignment_key("connection-a").unwrap());
}

#[test]
fn discovery_rejects_duplicate_wrong_scope_or_unbounded_resource_descriptions() {
    let pool = |namespace: &str| SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Pool,
        namespace: culprit_model::identity::NativeIdentity::new(namespace),
        native: culprit_model::identity::NativeIdentity::new("pool"),
    };
    let request = super::ResourceDiscoveryRequest { kind: SharedResourceKind::Pool, budget: Default::default() };
    let valid = super::CollectionResource {
        identity: pool("server-one"),
        collections: vec!["resource-history".to_owned()],
        observed_at: "2026-11-13T10:00:00Z".into(),
    };
    request.validate_result(std::slice::from_ref(&valid)).unwrap();
    assert!(request.validate_result(&[valid.clone(), valid.clone()]).is_err());
    let mut invalid = valid.clone();
    invalid.identity.kind = SharedResourceKind::Instance;
    assert!(request.validate_result(&[invalid]).is_err());
    let mut invalid = valid.clone();
    invalid.collections.push("resource-history".to_owned());
    assert!(request.validate_result(&[invalid]).is_err());
    let mut invalid = valid.clone();
    invalid.identity.namespace.id.clear();
    assert!(request.validate_result(&[invalid]).is_err());
    let mut invalid = valid;
    invalid.observed_at = "unknown".into();
    assert!(request.validate_result(&[invalid]).is_err());
}

fn scanned(database: &str) -> (ServerInfo, DatabaseIdentity) {
    let server = ServerInfo {
        engine: ENGINE,
        product: "unknown".into(),
        version: "unknown".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: database.into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: true,
        capabilities: Vec::new(),
        missing: Vec::new(),
    };
    let mut identity = DatabaseIdentity::server(ENGINE, database, "first.invalid", 1000, None);
    identity.incarnation = Some("native-42".into());
    (server, identity)
}

#[test]
fn a_read_belongs_to_a_scan_by_the_identity_that_the_server_gave_the_database() {
    let (server, identity) = scanned("app");
    let same = CollectionTarget::Database(identity.clone());
    assert!(same.compare_with_scan(&server, Some(&identity)).allows_comparison());
    assert!(same.is_scanned_database(&server, Some(&identity)));

    let mut renamed = DatabaseIdentity::server(ENGINE, "before", "other.invalid", 1001, None);
    renamed.incarnation = identity.incarnation.clone();
    let renamed = CollectionTarget::Database(renamed);
    assert!(renamed.is_scanned_database(&server, Some(&identity)));
    assert_eq!(
        renamed.compare_with_scan(&server, Some(&identity)),
        Comparison::Incompatible(ComparisonReason::DifferentDatabase)
    );

    let (other_server, other) = scanned("other");
    assert!(!same.is_scanned_database(&other_server, Some(&identity)));
    assert!(!same.is_scanned_database(&server, Some(&other)));
}

#[test]
fn a_read_never_belongs_to_a_scan_when_either_database_is_unknown() {
    let (server, identity) = scanned("app");
    let unknown = Comparison::Incompatible(ComparisonReason::UnknownIdentity);
    let same = CollectionTarget::Database(identity.clone());
    assert_eq!(same.compare_with_scan(&server, None), unknown);
    assert!(!same.is_scanned_database(&server, None));
    let pool = CollectionTarget::Shared(resource(SharedResourceKind::Pool, "instance"));
    assert_eq!(pool.compare_with_scan(&server, Some(&identity)), unknown);
    assert!(!pool.is_scanned_database(&server, Some(&identity)));
    for incarnation in [None, Some("  ".to_owned())] {
        let blank = DatabaseIdentity { incarnation, ..identity.clone() };
        assert!(!CollectionTarget::Database(blank.clone()).is_scanned_database(&server, Some(&identity)));
        assert!(!same.is_scanned_database(&server, Some(&blank)));
    }
    let foreign = ServerInfo { engine: OTHER_ENGINE, ..server };
    assert_eq!(
        same.compare_with_scan(&foreign, Some(&identity)),
        Comparison::Incompatible(ComparisonReason::DifferentEngine)
    );
    assert!(!same.is_scanned_database(&foreign, Some(&identity)));
}

#[test]
fn a_server_hides_one_part_of_itself_only_if_it_says_the_other() {
    let member = Some(resource(SharedResourceKind::Node, "replica"));
    let start = Some("first".to_owned());
    let digest = culprit_model::plan::digest(b"route");
    let connection = ConfiguredConnectionIdentity::new("fixture", &digest, "app", ENGINE).unwrap();
    let connection = CollectionTarget::ConfiguredConnection(connection);
    let (_, database) = scanned("app");
    let database = CollectionTarget::Database(database);
    let on = |member: &Option<SharedResourceIdentity>, epoch: &Option<String>| SourcePartition::InstanceLocal {
        member: member.clone(),
        epoch: epoch.clone(),
    };
    // An event has its own time. So it's enough to know who had it.
    for (partition, hidden, places_events) in [
        (on(&member, &start), None, true),
        (on(&member, &None), Some(MissingIdentity::Epoch), true),
        (on(&None, &start), Some(MissingIdentity::Member), false),
        (on(&None, &None), None, false),
        (SourcePartition::Target, None, true),
    ] {
        assert_eq!(partition.hidden_part(), hidden, "{partition:?}");
        assert_eq!(partition.places_events(), places_events, "{partition:?}");
        let mut without_an_id = database.clone();
        let CollectionTarget::Database(address) = &mut without_an_id else { unreachable!() };
        address.incarnation = None;
        assert_eq!(partition.places_database(&database), places_events, "{partition:?}");
        assert_eq!(partition.places_database(&without_an_id), partition.is_qualified(), "{partition:?}");
        let identifies = |target, stream| partition.identifies_rows_of(target, stream);
        assert_eq!(identifies(&database, TelemetryStream::DeadlockEvents), places_events, "{partition:?}");
        assert_eq!(identifies(&database, TelemetryStream::ResourceSamples), partition.is_qualified(), "{partition:?}");
        assert!(
            identifies(&database, TelemetryStream::OperationalSamples),
            "a row of a snapshot belongs to its capture"
        );
        assert!(!identifies(&connection, TelemetryStream::DeadlockEvents), "nobody knows which server that is");
        assert!(identifies(&connection, TelemetryStream::OperationalSamples));
    }
}

/// Two servers can have started at the same time, so a start alone names nobody. And a name alone doesn't say that the
/// server is still the same run, unless its engine says that a session is known all the same.
#[test]
fn a_source_can_be_followed_if_it_names_itself_and_says_its_start_or_that_it_hides_it() {
    use culprit_model::UnplacedAnswer;
    let hidden = HiddenStart { answer: UnplacedAnswer::new("start", None).needs("the right"), ran_since: None };
    let named = resource(SharedResourceKind::Node, "server");
    let on = |member: Option<&SharedResourceIdentity>, epoch: Option<&str>| SourcePartition::InstanceLocal {
        member: member.cloned(),
        epoch: epoch.map(str::to_owned),
    };
    for (partition, start, follows, without_a_word) in [
        (on(Some(&named), Some("run")), Some("run"), true, true),
        (on(Some(&named), None), None, true, false),
        (on(None, Some("run")), Some("run"), false, false),
        (on(None, None), None, false, false),
    ] {
        assert_eq!(partition.can_be_followed(Some(&hidden)), follows, "{partition:?}");
        assert_eq!(partition.names_a_run(start, Some(&hidden)), follows, "{partition:?}");
        assert_eq!(partition.can_be_followed(None), without_a_word, "{partition:?}");
        assert_eq!(partition.names_a_run(start, None), without_a_word, "{partition:?}");
    }
    // A database is known by its own name, and that says nothing about the server that runs it.
    let database = SourcePartition::Target;
    assert!(database.can_be_followed(None) && database.names_a_run(Some("run"), None));
    assert!(!database.names_a_run(None, None) && !database.names_a_run(None, Some(&hidden)));
}

#[test]
fn rows_that_the_database_keeps_need_its_id_or_a_server_that_names_itself() {
    let (_, database) = scanned("app");
    let member = Some(resource(SharedResourceKind::Node, "replica"));
    let on = |start: Option<&str>| SourcePartition::InstanceLocal {
        member: member.clone(),
        epoch: start.map(str::to_owned),
    };
    let read = |partition: SourcePartition, from: &str, until: &str| NativeReadContext {
        target: CollectionTarget::Database(database.clone()),
        partition,
        database_writable: Some(true),
        observed_from: format!("2026-01-01T10:00:{from}Z"),
        observed_until: format!("2026-01-01T10:00:{until}Z"),
    };
    for partition in [SourcePartition::Target, on(Some("first"))] {
        let (first, next) = (read(partition.clone(), "00", "01"), read(partition.clone(), "02", "03"));
        assert!(first.names_its_database());
        assert!(next.follows_database_read(&first) && !first.follows_database_read(&next));
        assert!(read(partition.clone(), "00", "05").completes_database_read(&first));
        assert!(!next.completes_database_read(&first));
        assert!(!read(on(Some("second")), "02", "03").follows_database_read(&first), "another start or no start");
        let copy = NativeReadContext { database_writable: Some(false), ..next.clone() };
        assert!(!copy.follows_database_read(&first));
        let unknown = NativeReadContext { database_writable: None, ..first };
        assert!(!NativeReadContext { database_writable: None, ..next }.follows_database_read(&unknown));
    }
    let on_a_copy = |member, until| {
        let partition = SourcePartition::InstanceLocal { member, epoch: None };
        NativeReadContext { database_writable: Some(false), ..read(partition, "00", until) }
    };
    let named = on_a_copy(member.clone(), "01");
    assert!(named.names_its_database() && !named.names_only_its_database());
    assert!(on_a_copy(member.clone(), "05").completes_database_read(&named));
    let another = Some(resource(SharedResourceKind::Node, "another-replica"));
    assert!(!on_a_copy(another, "05").completes_database_read(&named));
    assert!(!on_a_copy(None, "01").names_its_database(), "a copy that doesn't say which one it is");
    for partition in [SourcePartition::Target, on(None)] {
        let mut nameless = read(partition, "00", "01");
        assert!(nameless.names_its_database());
        let CollectionTarget::Database(database) = &mut nameless.target else { panic!("a database") };
        database.incarnation = None;
        assert!(!nameless.names_its_database());
    }
    // A restart in between is no other history, but the counters of a server need more.
    let at = |from, until| read(SourcePartition::Target, from, until);
    assert!(!at("02", "03").matches_earlier_scope(&at("00", "01")));
}

/// Several databases can wait in the same queues. Their incidents become one only if both reads name the same run of the same
/// server. A database without that would take the trouble of another one for its own.
#[test]
fn a_process_is_shared_only_if_one_run_of_a_server_of_this_engine_is_named() {
    let database = CollectionTarget::Database(DatabaseIdentity::server(ENGINE, "app", "first.invalid", 1000, None));
    let run_of = |member: Option<SharedResourceIdentity>, epoch: Option<&str>| SourcePartition::InstanceLocal {
        member,
        epoch: epoch.map(str::to_owned),
    };
    let instance = || resource(SharedResourceKind::Instance, "machine");
    let pool = || resource(SharedResourceKind::Pool, "server");
    let run = Some("started");
    for member in [instance(), pool()] {
        assert!(run_of(Some(member.clone()), run).is_a_process_of(&database), "{:?}", member.kind);
        let itself = CollectionTarget::Shared(member.clone());
        assert!(!run_of(Some(member), run).is_a_process_of(&itself), "a server doesn't share itself");
    }
    let foreign = SharedResourceIdentity { engine: OTHER_ENGINE, ..instance() };
    let mut nameless = instance();
    nameless.native = NativeIdentity::new("");
    for (partition, why) in [
        (SourcePartition::Target, "it names nothing"),
        (run_of(None, run), "it names no server"),
        (run_of(Some(instance()), None), "it doesn't say which run"),
        (run_of(Some(instance()), Some("")), "it doesn't say which run"),
        (run_of(Some(nameless), run), "the server has no name"),
        (run_of(Some(foreign), run), "another engine"),
        (run_of(Some(resource(SharedResourceKind::Node, "cluster")), run), "a node has a copy, and not a part"),
    ] {
        assert!(!partition.is_a_process_of(&database), "{why}");
    }
}

#[test]
fn a_question_goes_only_to_the_server_that_was_polled() {
    let [one, two] = ["one", "two"].map(|name| resource(SharedResourceKind::Instance, name));
    let polled = CollectionTarget::Shared(one.clone());
    let database = DatabaseIdentity::server(ENGINE, "app", "fixture.invalid", 1000, None).into();
    let asked = |resource: &SharedResourceIdentity| CollectionSubject::Shared { resource: resource.clone() };
    assert!(asked(&one).is_where(&polled) && CollectionSubject::Database.is_where(&database));
    assert!(!asked(&two).is_where(&polled));
    assert!(!asked(&one).is_where(&database) && !CollectionSubject::Database.is_where(&polled));
}

#[test]
fn a_whole_server_owns_its_reads_without_being_a_database() {
    let server = resource(SharedResourceKind::Instance, "one");
    let read = |target: CollectionTarget, database_writable, epoch: &str| NativeReadContext {
        target,
        partition: SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: Some(epoch.into()) },
        database_writable,
        observed_from: "2026-01-01T00:00:00Z".into(),
        observed_until: "2026-01-01T00:00:00Z".into(),
    };
    let database = DatabaseIdentity::server(ENGINE, "app", "fixture.invalid", 1000, None);
    let of_a_database = |epoch: &str| read(database.clone().into(), Some(true), epoch);
    let of_a_server = |epoch: &str| read(CollectionTarget::Shared(server.clone()), None, epoch);
    for of_one in [&of_a_database as &dyn Fn(&str) -> NativeReadContext, &of_a_server] {
        let first = of_one("started");
        assert!(first.matches_earlier_scope(&first));
        assert!(!of_one("started again").matches_earlier_scope(&first));
    }
    let [database, server] = [of_a_database("started"), of_a_server("started")];
    assert!(database.same_local_database_owner(&database));
    assert!(!server.same_local_database_owner(&server), "it can't speak for one of its databases");
}
