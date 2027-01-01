use super::{CollectionDescription, SnapshotDataset, SourceObservation};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ActivityObservation, ExportedRecord, StateSnapshotDescription, TelemetryRecord};
use culprit_model::identity::{DatabaseIdentity, SharedResourceKind};
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SharedResourceIdentity,
    SourceContinuity, TelemetryInterval,
};
use culprit_model::{
    MeasurementScope,
    coverage::{SourceState, StateSourceCoverage},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_protocol::SourcePartition;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, QueryHistoryDescription};
use serde_json::json;

fn member(name: &str) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("native-logical-database"),
        native: NativeIdentity::new(name),
    }
}

fn source(partition: SourcePartition) -> CollectionDescription {
    let epoch = match &partition {
        SourcePartition::Target => Some("native-start".into()),
        SourcePartition::InstanceLocal { epoch, .. } => epoch.clone(),
    };
    let complete = partition.is_qualified();
    CollectionDescription {
        partition,
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "logical.invalid",
            1433,
            None,
        )
        .into(),
        source: "native-activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: Some(true),
            epoch,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:00Z".into(),
            at: "2020-01-01T12:00:00Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::observed("native-activity".into(), 1, complete),
        }),
    }
}

fn local(name: &str, epoch: &str) -> SourcePartition {
    SourcePartition::InstanceLocal { member: Some(member(name)), epoch: Some(epoch.into()) }
}

fn row() -> ActivityObservation {
    serde_json::from_value(json!({
        "key":{"session":{"id":"61","generation":"2020-01-01T07:00:00.1533333"},"request":{"id":"0","generation":"request-1"}},
        "blocking_status":"known", "waiting_on_lock":null, "idle":false, "scope":"request-database",
        "state":"running", "database":"db", "open_transactions":null,
        "session_counters":{},"request_counters":{},
        "statement":{"state":"unavailable","reason":"not-collected"}
    }))
    .unwrap()
}

fn capture(sequence: &str) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: "same-observation-token".into(),
        revision: Some(CaptureRevision {
            outbox_id: "outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.into(),
        }),
    }
}

#[test]
fn actual_members_partition_local_heads_ranges_and_definitions_without_changing_the_database() {
    let left = source(local("member-a", "native-start"));
    let right = source(local("member-b", "native-start"));
    assert_eq!(left.target.telemetry_id().unwrap(), right.target.telemetry_id().unwrap());
    assert_ne!(left.logical_source_id().unwrap(), right.logical_source_id().unwrap());
    assert_ne!(left.captured_range().unwrap().scope_id, right.captured_range().unwrap().scope_id);
    let query = NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
    assert_ne!(query.definition_id(&left).unwrap(), query.definition_id(&right).unwrap());
    assert!(!left.diagnostic_scope().unwrap().same_member(&right.diagnostic_scope().unwrap()));
}

#[test]
fn role_is_observed_state_and_native_restart_changes_scope_without_creating_another_member() {
    let original = source(local("member-a", "native-start"));
    let mut role = original.clone();
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut role.observation else {
        panic!()
    };
    frame.database_writable = Some(false);
    assert_ne!(original, role);
    assert_eq!(original.logical_source_id().unwrap(), role.logical_source_id().unwrap());
    assert_eq!(original.captured_range().unwrap().scope_id, role.captured_range().unwrap().scope_id);
    let restarted = source(local("member-a", "new-native-start"));
    assert_eq!(original.logical_source_id().unwrap(), restarted.logical_source_id().unwrap());
    assert_ne!(original.captured_range().unwrap().scope_id, restarted.captured_range().unwrap().scope_id);
    let before = original.diagnostic_scope().unwrap();
    let after = restarted.diagnostic_scope().unwrap();
    assert!(before.same_member(&after));
    assert_ne!(before.key().unwrap(), after.key().unwrap());
}

#[test]
fn target_history_has_one_database_namespace_independent_of_native_replica_cohorts() {
    let mut target = source(SourcePartition::Target);
    target.observation = SourceObservation::QueryHistory(QueryHistoryDescription {
        recording: culprit_protocol::IntervalRecording::Throughout,
        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
        acquisition_owner: None,
        population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
        population_catalog: None,
        waits: None,
        interval: TelemetryInterval {
            native_id: "7".into(),
            from: "2020-01-01T11:00:00Z".into(),
            until: "2020-01-01T12:00:00Z".into(),
        },
        unlisted: vec![],
        dimensions: [("replica_group_id".into(), vec!["1".into(), "2".into()])].into(),
        native_properties: [("reader_member".into(), "member-a".into())].into(),
    });
    let mut another = target.clone();
    let SourceObservation::QueryHistory(history) = &mut another.observation else { panic!() };
    history.native_properties.insert("reader_member".into(), "member-b".into());
    assert_ne!(target, another);
    assert_eq!(target.logical_source_id().unwrap(), another.logical_source_id().unwrap());
    assert_eq!(target.captured_range().unwrap().scope_id, another.captured_range().unwrap().scope_id);
    let query = NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
    assert_eq!(query.definition_id(&target).unwrap(), query.definition_id(&another).unwrap());
}

#[test]
fn unknown_local_authority_keeps_partial_points_capture_local_and_denies_stable_definition_or_history_identity() {
    let roster = culprit_portable_roster::builtin_roster();
    for partition in [
        SourcePartition::InstanceLocal { member: None, epoch: None },
        SourcePartition::InstanceLocal { member: Some(member("member-a")), epoch: None },
        SourcePartition::InstanceLocal { member: None, epoch: Some("native-start".into()) },
    ] {
        let native = source(partition);
        assert!(native.partition_is_consistent());
        assert!(!native.is_partition_qualified());
        assert_eq!(
            native.partition.same_member(&native.partition),
            matches!(&native.partition, SourcePartition::InstanceLocal { member: Some(_), .. })
        );
        let first = ExportedRecord::new_in(
            &native,
            &capture("1"),
            TelemetryRecord::from(row()),
            crate::test_support::engine(&roster, &native.target.engine()),
        )
        .unwrap();
        let later = ExportedRecord::new_in(
            &native,
            &capture("2"),
            TelemetryRecord::from(row()),
            crate::test_support::engine(&roster, &native.target.engine()),
        )
        .unwrap();
        let snapshot = native.observation.activity().unwrap();
        let position = (&first.capture.observation_id, &row().key);
        let scoped = (&snapshot.epoch, snapshot.population, snapshot.scope, (&first.capture, position));
        let expected =
            native.partition.scoped_id("activity-observation-v1", &native.target, &native.source, &scoped).unwrap();
        assert_eq!(first.record_id.as_deref(), Some(expected.as_str()));
        assert_ne!(first.record_id, later.record_id, "collector revisions isolate otherwise unidentified raw points");
        let query = NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
        assert!(query.definition_id(&native).is_err());
        let plan = NativePlanIdentity { plan_id: "8".into(), query, qualifiers: Default::default() };
        assert!(plan.definition_id(&native).is_err());
        let mut forged = native;
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut forged.observation else {
            panic!()
        };
        frame.coverage.state = SourceState::Collected;
        frame.coverage.complete_scope = true;
        assert!(!forged.partition_is_consistent());
        assert!(
            ExportedRecord::new_in(
                &forged,
                &capture("1"),
                TelemetryRecord::from(row()),
                crate::test_support::engine(&roster, &forged.target.engine())
            )
            .is_err()
        );
    }
}

#[test]
fn wrong_engine_member_and_contradictory_native_epochs_cannot_gain_partition_authority() {
    let mut wrong = source(local("member-a", "native-start"));
    let SourcePartition::InstanceLocal { member, .. } = &mut wrong.partition else { panic!() };
    member.as_mut().unwrap().engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(!wrong.partition_is_consistent());
    assert!(wrong.captured_range().is_err());
    let mut wrong = source(local("member-a", "native-start"));
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut wrong.observation else {
        panic!()
    };
    frame.epoch = Some("different-native-start".into());
    assert!(!wrong.partition_is_consistent());
    assert!(wrong.diagnostic_scope().is_err());
}

#[test]
fn local_resource_header_requires_instance_catalog_authority_but_preserves_node_measurements() {
    let node = local("member-a", "native-start");
    let mut instance = node.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut instance else { panic!() };
    member.kind = SharedResourceKind::Instance;
    let description = |dataset| StateSnapshotDescription {
        dataset,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 0,
        sources: vec![StateSourceCoverage::collected("native-observation".into(), 0)],
    };
    for (dataset, partition, expected) in [
        (SnapshotDataset::Tables, instance.clone(), true),
        (SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::IndexOperations)), instance.clone(), true),
        (SnapshotDataset::Tables, node.clone(), false),
        (SnapshotDataset::Cleanup, node.clone(), true),
        (SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)), node, true),
        (SnapshotDataset::Settings, instance, false),
        (SnapshotDataset::Cleanup, SourcePartition::Target, false),
    ] {
        let mut original = source(partition);
        original.observation = SourceObservation::local_resource(description(dataset), false);
        let restored: CollectionDescription = serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
        assert_eq!(original.partition_is_consistent(), expected, "{dataset:?}");
        assert_eq!(restored.partition_is_consistent(), expected, "{dataset:?}");
    }
}

/// Two incidents are taken for one because of this name, so nothing else may stand there.
#[test]
fn a_database_can_only_share_a_known_run_of_a_pool_of_its_own_engine() {
    let pool = |engine| SharedResourceIdentity {
        engine,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("logical-server"),
        native: NativeIdentity::new("pool"),
    };
    let run = |engine, epoch: Option<&str>| SourcePartition::InstanceLocal {
        member: Some(pool(engine)),
        epoch: epoch.map(str::to_owned),
    };
    let accepts = |process: Option<SourcePartition>| {
        let mut read = source(local("member-a", "native-start"));
        let snapshot = StateSnapshotDescription {
            dataset: SnapshotDataset::Cleanup,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::collected("native-observation".into(), 0)],
        };
        read.observation = SourceObservation::local_resource(snapshot, true).shared_with(process);
        read.partition_is_consistent()
    };
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
    assert!(accepts(None));
    assert!(accepts(Some(run(MSSQL, Some("native-start")))));
    assert!(!accepts(Some(run(MSSQL, None))), "without its start nobody knows which process it was");
    assert!(!accepts(Some(run(POSTGRES, Some("native-start")))));
    assert!(!accepts(Some(local("member-a", "native-start"))), "that is the database's own server");
    assert!(!accepts(Some(SourcePartition::Target)));
}

/// A forecast needs weeks of levels. It would begin anew with every failover if each server had its own.
#[test]
fn the_levels_of_the_writable_copy_go_on_after_a_failover_and_each_readable_copy_has_its_own() {
    use crate::retained_synthesis::collected_evidence::series_of;
    let read = |name: &str, writable| {
        let mut read = source(local(name, "native-start"));
        let snapshot = StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::collected("native-observation".into(), 0)],
        };
        read.observation = SourceObservation::local_resource(snapshot, writable);
        read
    };
    let series = |name: &str, writable| series_of(&read(name, writable)).unwrap();
    assert_eq!(series("member-a", true), series("member-b", true));
    assert_ne!(series("member-a", false), series("member-b", false));
    assert_ne!(series("member-a", false), series("member-a", true));
    // Whoever looks for the newest state of each server still finds one for each.
    let newest = |name: &str| read(name, true).logical_source_id().unwrap();
    assert_ne!(newest("member-a"), newest("member-b"));
}

/// Three bytes of a log.
fn followed_log() -> CollectionDescription {
    use crate::telemetry::SnapshotCaptureHeader;
    use culprit_model::plan::digest;
    use culprit_protocol::{CollectionTarget, FileFeedPosition, FileFeedRange};

    let resource = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("log-cluster"),
        native: NativeIdentity::new("log-instance"),
    };
    let range = FileFeedRange {
        feed_id: digest(b"feed"),
        previous: None,
        from: None,
        end: FileFeedPosition {
            segment: 0,
            file_id: digest(b"file-id"),
            offset: 3,
            anchor: digest(b"abc"),
            sealed: false,
            began: None,
        },
    };
    CollectionDescription {
        target: CollectionTarget::Shared(resource.clone()),
        source: range.source_id(),
        partition: SourcePartition::InstanceLocal { member: Some(resource), epoch: Some("native-start".into()) },
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::NativeFailures,
                observed_from: "2026-11-28T01:00:00Z".into(),
                observed_until: "2026-11-28T01:00:01Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::collected("native-failures".into(), 0)],
            },
            header: Some(SnapshotCaptureHeader::FileFeed(Box::new(range))),
            scope: None,
        },
    }
}

#[test]
fn a_file_feed_cannot_gain_an_engine_scope_or_hide_its_range_at_partition_admission() {
    use crate::facts::EngineFact;
    use culprit_postgres_knowledge::facts::PostgresFact;

    let mut source = followed_log();
    assert!(source.partition_is_consistent());
    assert!(source.captured_range().is_ok());
    let SourceObservation::Snapshot { scope, .. } = &mut source.observation else { unreachable!() };
    *scope = Some(EngineFact::Postgres(PostgresFact::ReadableSecondaryRecoveryScope));
    let restored: CollectionDescription = serde_json::from_value(serde_json::to_value(&source).unwrap()).unwrap();
    for invalid in [source, restored] {
        assert!(!invalid.partition_is_consistent());
        assert!(invalid.captured_range().is_err());
    }
}

#[test]
fn a_read_of_a_followed_log_ends_after_it_began_and_has_no_more_records_than_bytes() {
    let read = |observed_until: &str, records| {
        let mut source = followed_log();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
        snapshot.observed_until = observed_until.into();
        snapshot.records = records;
        snapshot.sources = vec![StateSourceCoverage::collected("native-failures".into(), records)];
        source.observation.covers_request()
    };
    assert!(read("2026-11-28T01:00:01Z", 3));
    assert!(!read("2026-11-28T00:59:59Z", 3));
    assert!(!read("2026-11-28T01:00:01Z", 4));
}

#[test]
fn paged_and_completed_snapshots_share_the_native_question_target_and_clock_proof() {
    use crate::telemetry::{PagedCaptureHeader, PagedSnapshotDescription, SnapshotCaptureHeader};
    use culprit_protocol::CollectionTarget;

    let (completed, _) = crate::telemetry::source_read::tests::snapshot_request_fixture();
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(receipt)), .. } =
        &completed.observation
    else {
        panic!()
    };
    let mut paged = completed.clone();
    paged.observation = SourceObservation::paged_source_read(
        PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from.clone(),
            sources: snapshot.sources.iter().map(|source| source.source.clone()).collect(),
        },
        completed.observation.source_read_question().unwrap(),
        receipt.focus_key.clone(),
        receipt.execution.clone(),
    );
    let mut changed_end = completed.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut changed_end.observation else { panic!() };
    snapshot.observed_until = "2020-01-01T12:00:04Z".into();
    assert!(snapshot.is_valid());
    assert!(!changed_end.partition_is_consistent());
    for original in [paged, completed] {
        assert!(original.partition_is_consistent());
        let mut foreign = original.clone();
        foreign.target = CollectionTarget::Database(DatabaseIdentity::server(
            original.target.engine(),
            "foreign",
            "other.invalid",
            1433,
            None,
        ));
        assert!(!foreign.partition_is_consistent());

        let mut earlier = original.clone();
        let receipt = match &mut earlier.observation {
            SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. }
            | SourceObservation::PagedSnapshot { header: Some(PagedCaptureHeader::SourceRead(header)), .. } => header,
            _ => panic!(),
        };
        receipt.execution.observed_from = "2020-01-01T12:00:01Z".into();
        assert!(receipt.execution.is_valid());
        assert!(!earlier.partition_is_consistent());

        let mut unscoped = original;
        match &mut unscoped.observation {
            SourceObservation::Snapshot { scope, .. } | SourceObservation::PagedSnapshot { scope, .. } => *scope = None,
            _ => panic!(),
        }
        assert!(!unscoped.partition_is_consistent());
    }
}

#[test]
fn unknown_member_accepts_stopped_snapshots_but_requires_the_declared_source_population() {
    let mut native = source(SourcePartition::InstanceLocal { member: None, epoch: Some("native-start".into()) });
    native.source = "native-catalog".into();
    let mut snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Tables,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 0,
        sources: vec![StateSourceCoverage::observed("tables".into(), 0, false)],
    };
    for records in [0, 1] {
        snapshot.records = records;
        snapshot.sources[0].records = records;
        native.observation = SourceObservation::plain_snapshot(snapshot.clone());
        assert!(native.partition_is_consistent());
        assert!(native.captured_range().is_ok());
    }
    snapshot.sources[0].records = 0;
    native.observation = SourceObservation::plain_snapshot(snapshot.clone());
    assert!(!native.partition_is_consistent());
    assert!(native.captured_range().is_err());

    snapshot.records = 0;
    snapshot.sources.clear();
    native.observation = SourceObservation::plain_snapshot(snapshot);
    assert!(!native.partition_is_consistent());
    assert!(native.captured_range().is_err());
}

#[test]
fn unknown_member_requires_consistent_activity_counts_and_a_named_provisional_page() {
    use crate::telemetry::PagedSnapshotDescription;

    let mut native = source(SourcePartition::InstanceLocal { member: None, epoch: None });
    assert!(native.partition_is_consistent());
    let SourceObservation::Activity { snapshot, .. } = &mut native.observation else { panic!() };
    snapshot.observations = 0;
    assert!(!native.partition_is_consistent());

    let mut page = PagedSnapshotDescription {
        dataset: SnapshotDataset::Tables,
        observed_from: "2020-01-01T12:00:00Z".into(),
        sources: vec!["tables".into()],
    };
    native.source = "native-catalog".into();
    native.observation = SourceObservation::paged(page.clone());
    assert!(native.partition_is_consistent());
    page.sources.clear();
    native.observation = SourceObservation::paged(page);
    assert!(!native.partition_is_consistent());
}
