//! What a saved read of a group's member recorded about itself, and which rows that accepts.

use super::*;
use crate::{
    facts::MysqlFact,
    galera::MARIADB_GALERA_FIELDS,
    group_replication::{MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE},
    reads::Flavor,
};
use culprit_model::{CaptureIdentity, CaptureRevision, SharedResourceIdentity, SharedResourceKind, plan::digest};
use culprit_protocol::{
    ObservedSample, ObservedSourceId, REPRESENTATION_VERSION, TelemetryStream, batch_id,
    own_rows::test_support::SavedRead,
    replication_pressure::{MemberRow, OwnMembers},
};

type Fact = MysqlFact<(), (), ()>;

pub(crate) fn galera_point() -> MariadbGaleraPoint {
    MariadbGaleraPoint {
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        available_variables: MARIADB_GALERA_FIELDS.map(str::to_owned).into(),
        node_name: Some("db-2".into()),
        ready: Some(true),
        connected: Some(true),
        component_status: Some("Primary".into()),
        local_state: Some("4".into()),
        local_state_comment: Some("Synced".into()),
        cluster_size: Some(Counter::new(3)),
        cluster_state_uuid: Some("aaaaaaaa-0000-4000-8000-000000000001".into()),
        local_state_uuid: Some("aaaaaaaa-0000-4000-8000-000000000001".into()),
        node_uuid: Some("bbbbbbbb-0000-4000-8000-000000000002".into()),
        receive_queue: Some(Counter::new(2)),
        send_queue: Some(Counter::new(3)),
        certification_failures: Some(Counter::new(9_007_199_254_740_993)),
        applier_aborts: Some(Counter::new(7)),
        replays: Some(Counter::new(11)),
        local_commits: Some(Counter::new(u64::MAX)),
        paused_fraction: Some("0.125000".into()),
        paused_nanoseconds: Some(Counter::new(123_456_789)),
        pauses_sent: Some(Counter::new(5)),
    }
}

pub(crate) fn group_statistics() -> MysqlGroupReplicationPoint {
    MysqlGroupReplicationPoint::Statistics(Box::new(MysqlGroupStatistics {
        group_id: "group-native".into(),
        member_id: "remote-member".into(),
        channel: "group_replication_applier".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        view_id: Some("view-original".into()),
        certification_queue: Some(Counter::new(0)),
        checked: Some(Counter::new(u64::MAX)),
        conflicts: Some(Counter::new(9_007_199_254_740_993)),
        rows_validating: None,
        applier_queue: Some(Counter::new(3)),
        remote_applied: None,
        local_proposed: Some(Counter::new(17)),
        local_rollback: Some(Counter::new(1)),
    }))
}

struct Saved {
    read: SavedRead<MysqlCaptureDataset>,
    scope: Fact,
}

impl Saved {
    fn new(
        observer: SharedResourceIdentity,
        dataset: InstanceRead,
        source: &str,
        scope: Fact,
        sources: Vec<StateSourceCoverage>,
    ) -> Self {
        let read = SavedRead {
            target: CollectionTarget::Shared(observer.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(observer),
                epoch: Some("original-process".into()),
            },
            source: source.into(),
            snapshot: StateSnapshotDescription {
                dataset: dataset.dataset(),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources,
            },
            continuity: SourceContinuity::Unverified,
            bare: false,
        };
        Self { read, scope }
    }

    fn bound(&self) -> Option<(ReplicationCaptureScope<'_>, NativeReadContext)> {
        self.scope.replication_capture(&self.read, &self.read.snapshot)
    }

    fn accepts(&self, row: Fact) -> bool {
        self.scope.accepts_scoped_sample(&self.read, &self.read.snapshot, Some(&row))
    }

    /// The same read by a server of another kind.
    fn observed_by(&mut self, change: impl FnOnce(&mut SharedResourceIdentity)) {
        let CollectionTarget::Shared(target) = &mut self.read.target else { panic!() };
        change(target);
        let SourcePartition::InstanceLocal { member, .. } = &mut self.read.partition else { panic!() };
        *member = Some(target.clone());
    }
}

fn galera() -> Saved {
    let node = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mariadb-server-uid"),
        native: NativeIdentity::new("iFL88RG7XPipmQ5HOnA9iLqJw6w="),
    };
    let metadata = MariadbGaleraMetadata { observed_at: "2020-01-01T00:00:00Z".into(), enabled: Some(true) };
    Saved::new(
        node,
        InstanceRead::Galera,
        MARIADB_GALERA_SOURCE,
        Fact::GaleraScope { metadata: Box::new(metadata) },
        vec![StateSourceCoverage::collected(MARIADB_GALERA_SOURCE.into(), 1)],
    )
}

/// A capture that is already in a warehouse can't be read again.
#[test]
fn an_older_capture_is_complete_without_the_one_variable_that_nobody_asked_for_then() {
    let accepts = |missing: &str, change: fn(&mut MariadbGaleraPoint)| {
        let mut point = galera_point();
        point.available_variables.retain(|name| name != missing);
        change(&mut point);
        galera().accepts(Fact::MariadbGalera(Box::new(point)))
    };
    assert!(accepts("wsrep_flow_control_sent", |point| point.pauses_sent = None));
    assert!(!accepts("wsrep_local_send_queue", |point| point.send_queue = None), "it says that it has all");
    assert!(!accepts("wsrep_flow_control_sent", |_| ()), "it has a number of a variable that it doesn't have");
}

fn group() -> Saved {
    let metadata = MysqlGroupReplicationMetadata {
        observed_at: "2020-01-01T00:00:00Z".into(),
        group_id: Some("group-native".into()),
        plugin_status: Some("ACTIVE".into()),
        members_layout: true,
        statistics_layout: true,
    };
    Saved::new(
        crate::instance::resource(Flavor::Mysql, "aaaaaaaa-0000-4000-8000-000000000001").unwrap(),
        InstanceRead::GroupReplication,
        MYSQL_GROUP_REPLICATION_SOURCE,
        Fact::GroupReplicationScope { metadata: Box::new(metadata) },
        vec![
            StateSourceCoverage::observed(MYSQL_GROUP_MEMBERS_SOURCE.into(), 0, true),
            StateSourceCoverage::collected(MYSQL_GROUP_STATISTICS_SOURCE.into(), 1),
        ],
    )
}

fn node_row(point: MariadbGaleraPoint) -> Fact {
    Fact::MariadbGalera(Box::new(point))
}

fn group_row(point: MysqlGroupReplicationPoint) -> Fact {
    Fact::MysqlGroupReplication(Box::new(point))
}

#[test]
fn a_nodes_point_preserves_wide_totals_current_queues_nulls_and_required_availability() {
    let point = galera_point();
    assert!(galera().accepts(node_row(point.clone())));
    assert_eq!(serde_json::from_value::<MariadbGaleraPoint>(serde_json::to_value(&point).unwrap()).unwrap(), point);
    let mut future_state = point.clone();
    future_state.local_state = Some("-1".into());
    future_state.component_status = Some("future-native-state".into());
    future_state.node_uuid = Some(String::new());
    assert!(future_state.is_valid());
    let mut unknown = point.clone();
    unknown.receive_queue = None;
    assert!(unknown.is_valid());
    let mut absent = unknown.clone();
    absent.available_variables.retain(|name| name != "wsrep_local_recv_queue");
    assert!(absent.is_valid());
    absent.receive_queue = Some(Counter::new(0));
    assert!(!absent.is_valid());
    for field in ["ready", "receive_queue", "paused_fraction", "node_uuid"] {
        let mut json = serde_json::to_value(&point).unwrap();
        json.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MariadbGaleraPoint>(json).is_err(), "{field}");
    }
    for value in ["NaN", "inf", "1.01", "-0.1"] {
        let mut invalid = point.clone();
        invalid.paused_fraction = Some(value.into());
        assert!(!invalid.is_valid(), "{value}");
    }
}

#[test]
fn a_groups_point_keeps_wide_numbers_nulls_and_zeros_as_the_member_said_them() {
    let point = group_statistics();
    assert!(group().accepts(group_row(point.clone())));
    let wire = serde_json::to_value(&point).unwrap();
    assert_eq!(serde_json::from_value::<MysqlGroupReplicationPoint>(wire).unwrap(), point);
    for field in ["certification_queue", "conflicts", "applier_queue", "view_id"] {
        let mut json = serde_json::to_value(&point).unwrap();
        json["data"].as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MysqlGroupReplicationPoint>(json).is_err(), "{field} can't become zero");
    }
}

#[test]
fn a_read_binds_its_dataset_and_its_scope_as_a_pair() {
    let mut node = galera();
    assert!(matches!(node.bound(), Some((ReplicationCaptureScope::Galera(..), _))));
    assert!(matches!(group().bound(), Some((ReplicationCaptureScope::Group(..), _))));
    assert!(!node.accepts(group_row(group_statistics())), "a node recorded no group");
    assert!(!group().accepts(node_row(galera_point())), "a group recorded no node");
    node.read.snapshot.dataset = InstanceRead::GroupReplication.dataset();
    assert!(node.bound().is_none());
    assert!(!node.accepts(node_row(galera_point())));
}

#[test]
fn only_a_server_of_the_kind_that_was_read_can_have_recorded_it() {
    let mut other_namespace = group();
    other_namespace.observed_by(|server| server.namespace = NativeIdentity::new("mariadb-server-uid"));
    assert!(other_namespace.bound().is_none());
    for mut saved in [galera(), group()] {
        assert!(saved.bound().is_some());
        saved.observed_by(|server| server.engine = EngineId::from_static("another-engine"));
        assert!(saved.bound().is_none());
    }
}

#[test]
fn a_node_that_is_on_but_said_nothing_is_no_empty_or_complete_healthy_population() {
    let mut silent = galera();
    silent.read.snapshot.records = 0;
    silent.read.snapshot.sources = vec![StateSourceCoverage::observed(MARIADB_GALERA_SOURCE.into(), 0, true)];
    assert!(silent.bound().is_none());
    let mut incomplete = galera_point();
    incomplete.available_variables.retain(|name| name != "wsrep_local_recv_queue");
    incomplete.receive_queue = None;
    assert!(incomplete.is_valid());
    assert!(!galera().accepts(node_row(incomplete)));
}

/// How many numbers of a row can grow, and whether its counters are those of the server that was read.
fn counted(saved: &Saved, row: &Fact, source: &str, key: &str) -> (usize, bool) {
    let source = ObservedSourceId::new(source);
    let sample = ObservedSample::plain(&source, key, MeasurementScope::Server);
    let revision = CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() };
    let capture = CaptureIdentity { observation_id: "member".into(), revision: Some(revision) };
    let stream = TelemetryStream::OperationalSamples;
    let reference = DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(&capture.observation_id, stream).unwrap(),
        capture,
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"scope"),
        stream,
        native_key: NativeRecordIdentity::Operational { source: source.as_str().into(), key: key.into() },
        record_id: digest(b"record").into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    };
    assert!(reference.is_valid(), "or no row has counters");
    let (read, snapshot) = (&saved.read, &saved.read.snapshot);
    assert_eq!(saved.scope.member_read(read, snapshot).is_some(), saved.bound().is_some());
    let readings =
        saved.scope.member_readings(read, snapshot, &[MemberRow { reference: &reference, sample, fact: row }]);
    (saved.scope.member_gauges(read, snapshot, sample, row).len(), readings.is_some())
}

#[test]
fn a_row_counts_under_its_own_key_and_its_counters_only_for_the_server_that_was_read() {
    let node = galera_point();
    let key = node.key().unwrap();
    let row = node_row(node);
    assert_eq!(counted(&galera(), &row, MARIADB_GALERA_SOURCE, &key), (2, true));
    assert_eq!(counted(&galera(), &row, MARIADB_GALERA_SOURCE, "another-key"), (0, false));
    assert_eq!(counted(&galera(), &row, MYSQL_GROUP_STATISTICS_SOURCE, &key), (0, false));
    assert_eq!(counted(&group(), &row, MARIADB_GALERA_SOURCE, &key), (0, false), "a group recorded no node");

    let of_member = |member: &str| {
        let mut saved = group();
        let mut point = group_statistics();
        let Fact::GroupReplicationScope { metadata } = &mut saved.scope else { panic!() };
        let MysqlGroupReplicationPoint::Statistics(statistics) = &mut point else { panic!() };
        statistics.member_id = member.into();
        statistics.group_id = "cccccccc-0000-4000-8000-000000000003".into();
        metadata.group_id = Some(statistics.group_id.clone());
        let key = point.key().unwrap();
        counted(&saved, &group_row(point), MYSQL_GROUP_STATISTICS_SOURCE, &key)
    };
    let another = of_member("bbbbbbbb-0000-4000-8000-000000000002");
    assert_eq!(another, (2, false), "it falls behind as well, but another server counts it");
    assert_eq!(of_member("aaaaaaaa-0000-4000-8000-000000000001"), (2, true));
}

/// The incident about a member remembers how many the group had, so that a new member in its place can end it.
#[test]
fn a_failed_member_knows_how_many_the_group_had() {
    use crate::group_replication::MysqlGroupMember;
    use culprit_protocol::diagnostic_revision::NativeIncident;

    let failed = MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
        group_id: "group-native".into(),
        member_id: "remote-member".into(),
        address: Some("db3:3306".into()),
        channel: "group_replication_applier".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        state: "UNREACHABLE".into(),
        role: None,
        version: None,
    }));
    let incident = |listed: StateSourceCoverage| {
        let mut saved = group();
        saved.read.snapshot.records = listed.records + 1;
        saved.read.snapshot.sources[0] = listed;
        let (scope, context) = saved.bound().unwrap();
        let member = scope.group(&context, &failed, failed.source(), &failed.key().unwrap()).unwrap();
        member.failure().unwrap()
    };
    let list = |members| StateSourceCoverage::observed(MYSQL_GROUP_MEMBERS_SOURCE.into(), members, true);
    let of_three = incident(list(3));
    assert_eq!(of_three.whole_at(), Some(3));
    let title = of_three.title().render();
    assert!(title.contains("db3:3306") && !title.contains("remote-member"), "nobody knows a server by its ID: {title}");
    assert_eq!(of_three.unlisted().len(), 2);
    assert_eq!(
        incident(list(2)).happens_to(),
        of_three.happens_to(),
        "the group got smaller, and it's still that member"
    );

    let part = StateSourceCoverage::observed(MYSQL_GROUP_MEMBERS_SOURCE.into(), 3, false);
    for unknown in [incident(list(1)), incident(part)] {
        assert!(unknown.is_valid());
        assert_eq!(unknown.whole_at(), None);
        assert_eq!(unknown.unlisted().len(), 1, "it says that the member is gone, and no number");
    }
}
