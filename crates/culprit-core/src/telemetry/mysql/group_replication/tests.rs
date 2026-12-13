use super::{
    CollectionDescription, SnapshotDataset, StateSnapshotDescription, group_point_fits_source,
    group_replication_context,
};
use crate::telemetry::MysqlReplicationGauge;
use crate::telemetry::NativeDataset;
use crate::telemetry::SourceObservation;
use crate::telemetry::{
    CollectionRequest, CollectionSelection, DiagnosticOriginalCondition, ExportedRecord, RecordedOperationalRead,
    ReplicationGauge, TelemetryRecord,
};
use culprit_model::SourceContinuity;
use culprit_model::{CaptureIdentity, NativeIdentity, SharedResourceKind, StateSourceCoverage};
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_knowledge::group_replication::{
    MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
};
use culprit_mysql_knowledge::group_replication::{
    MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
};
use culprit_protocol::replication_pressure::ReplicationSource;
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget, SourcePartition};
fn point() -> MysqlGroupReplicationPoint {
    MysqlGroupReplicationPoint::Statistics(Box::new(MysqlGroupStatistics {
        group_id: "group-native".into(),
        member_id: "remote-member".into(),
        channel: "group_replication_applier".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        view_id: Some("view-original".into()),
        certification_queue: Some("0".into()),
        checked: Some("18446744073709551615".into()),
        conflicts: Some("9007199254740993".into()),
        rows_validating: None,
        applier_queue: Some("3".into()),
        remote_applied: None,
        local_proposed: Some("17".into()),
        local_rollback: Some("1".into()),
    }))
}
fn source() -> CollectionDescription {
    let member = culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mysql,
        "aaaaaaaa-0000-4000-8000-000000000001",
    )
    .unwrap();
    CollectionDescription {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
        source: MYSQL_GROUP_REPLICATION_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![
                    StateSourceCoverage::observed(MYSQL_GROUP_MEMBERS_SOURCE.into(), 0, true),
                    StateSourceCoverage::collected(MYSQL_GROUP_STATISTICS_SOURCE.into(), 1),
                ],
            },
            crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope {
                metadata: Box::new(MysqlGroupReplicationMetadata {
                    observed_at: "2020-01-01T00:00:00Z".into(),
                    group_id: Some("group-native".into()),
                    plugin_status: Some("ACTIVE".into()),
                    members_layout: true,
                    statistics_layout: true,
                }),
            }),
        ),
    }
}
fn row(point: MysqlGroupReplicationPoint) -> TelemetryRecord {
    TelemetryRecord::Operational(crate::Observation::sample(
        point.source(),
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            crate::facts::MysqlFact::MysqlGroupReplication(Box::new(point)),
        )),
    ))
}
#[test]
fn native_group_points_keep_wide_integer_null_zero_and_independent_member_identity() {
    let roster = culprit_portable_roster::builtin_roster();
    let point = point();
    let source = source();
    assert!(group_point_fits_source(&point, &source));
    assert_eq!(
        serde_json::from_value::<MysqlGroupReplicationPoint>(serde_json::to_value(&point).unwrap()).unwrap(),
        point
    );
    let capture = CaptureIdentity { observation_id: "original".into(), revision: None };
    let exported = ExportedRecord::new_in(
        &source,
        &capture,
        row(point.clone()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    assert_eq!(exported.record, row(point));
    assert_eq!(source.snapshot_read_context().unwrap().database_writable, None);
    assert!(source.target.database().is_none());
}
#[test]
fn recorded_group_gauges_require_the_original_source_key_and_clock() {
    let source = source();
    let record = row(point());
    let samples = source.replication_samples(&record);
    assert_eq!(
        samples.iter().map(|sample| (sample.gauge, sample.value)).collect::<Vec<_>>(),
        [
            (ReplicationGauge::Mysql(MysqlReplicationGauge::CertificationQueue), 0),
            (ReplicationGauge::Mysql(MysqlReplicationGauge::ApplierQueue), 3)
        ]
    );

    let mut wrong_key = record.clone();
    let TelemetryRecord::Operational(point) = &mut wrong_key else { panic!() };
    point.key = "another-member".into();
    assert!(source.replication_samples(&wrong_key).is_empty());

    let mut wrong_source = record.clone();
    let TelemetryRecord::Operational(point) = &mut wrong_source else { panic!() };
    point.source = MYSQL_GROUP_MEMBERS_SOURCE.into();
    assert!(source.replication_samples(&wrong_source).is_empty());

    let mut wrong_clock = source;
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong_clock.observation else { panic!() };
    snapshot.observed_until = "2020-01-01T00:00:00.1Z".into();
    assert!(wrong_clock.replication_samples(&record).is_empty());
}

#[test]
fn malformed_counters_and_missing_required_nullable_fields_cannot_become_zero() {
    for value in ["-1", "1.5", "01", "NaN", "18446744073709551616", ""] {
        let mut point = point();
        let MysqlGroupReplicationPoint::Statistics(stats) = &mut point else { panic!() };
        stats.conflicts = Some(value.into());
        assert!(!point.is_valid(), "{value}");
    }
    for field in ["certification_queue", "conflicts", "applier_queue", "view_id"] {
        let mut json = serde_json::to_value(point()).unwrap();
        json["data"].as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MysqlGroupReplicationPoint>(json).is_err(), "{field}");
    }
}
#[test]
fn raw_export_refuses_foreign_group_scope_member_epoch_clock_layout_and_native_family() {
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
    ])
    .unwrap();
    for change in
        ["target", "member", "epoch", "engine", "group", "clock", "plugin", "layout", "dataset", "generic", "source"]
    {
        let mut source = source();
        match change {
            "target" => {
                source.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MYSQL,
                    "db",
                    "route.invalid",
                    3306,
                    None,
                )
                .into()
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.native.id = "other-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = None;
            }
            "engine" => {
                let CollectionTarget::Shared(target) = &mut source.target else { panic!() };
                target.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "source" => source.source = "replication-channels".into(),
            _ => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { metadata })),
                } = &mut source.observation
                else {
                    panic!()
                };
                match change {
                    "group" => metadata.group_id = Some("foreign-group".into()),
                    "clock" => snapshot.observed_until = snapshot.observed_from.clone(),
                    "plugin" => metadata.plugin_status = None,
                    "layout" => metadata.statistics_layout = false,
                    "dataset" => snapshot.dataset = SnapshotDataset::Operational,
                    "generic" => source.observation = SourceObservation::plain_snapshot(snapshot.clone()),
                    _ => unreachable!(),
                }
            }
        }
        if change == "engine" {
            assert!(group_replication_context(&source).is_err());
        }
        let owner_id = if change == "engine" {
            culprit_portable_roster::engine_ids::POSTGRES
        } else {
            culprit_portable_roster::engine_ids::MYSQL
        };
        let specimen = row(point());
        if change == "engine" {
            let owner = roster.require(&source.target.engine()).unwrap();
            let native = specimen.clone().into_export(&source, owner.spec()).expect_err(change);
            assert_eq!(native.diagnostic().unwrap().locator(), Some("telemetry.export.scoped_operational_row_matches"));
        }
        let error = ExportedRecord::new_in(
            &source,
            &CaptureIdentity { observation_id: "original".into(), revision: None },
            specimen,
            crate::test_support::engine(&roster, &owner_id),
        )
        .expect_err(change);
        if change == "engine" {
            assert_eq!(error.diagnostic().unwrap().locator(), Some("telemetry.export.owner_matches_capture"));
        }
    }
}
#[test]
fn known_shared_instance_selection_is_required_without_database_scope_from_names() {
    let source = source();
    let CollectionTarget::Shared(resource) = source.target else { panic!() };
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
            MysqlDataset::GroupReplication,
        ))),
        budget: CollectionBudget::default(),
    };
    assert!(request.validate().is_ok());
    let mut wrong = request.clone();
    wrong.subject = CollectionSubject::Database;
    assert!(wrong.validate().is_err());
    let mut wrong = request;
    let CollectionSubject::Shared { resource } = &mut wrong.subject else { panic!() };
    resource.kind = SharedResourceKind::Pool;
    assert!(wrong.validate().is_err());
}
#[test]
fn sharing_withdraws_each_original_instead_of_preserving_native_ownership_or_a_healthy_zero() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mysql-demo.json")))
            .unwrap();
    crate::facts::mysql::GROUP_REPLICATION.replace_for_test(
        &mut snapshot,
        vec![RecordedOperationalRead::Unavailable {
            reason: culprit_model::message!("view.group_replication.invalid"),
        }],
    );
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(
        matches!(&crate::facts::mysql::GROUP_REPLICATION.copies(&shared)[0],RecordedOperationalRead::Unavailable{reason} if reason==&culprit_model::message!("view.group_replication.sharing_withheld"))
    );
    assert_eq!(
        crate::facts::mysql::GROUP_REPLICATION
            .copies(&crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()),
        crate::facts::mysql::GROUP_REPLICATION.copies(&shared)
    );
}

#[test]
fn membership_failures_require_a_native_adverse_state_in_the_observed_group() {
    let mut header = source();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { .. })),
    } = &mut header.observation
    else {
        panic!()
    };
    snapshot.sources = vec![
        StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), 1),
        StateSourceCoverage::collected(MYSQL_GROUP_STATISTICS_SOURCE.into(), 0),
    ];
    for (group, state, expected) in [
        ("group-native", "ERROR", true),
        ("group-native", "UNREACHABLE", true),
        ("foreign", "UNREACHABLE", false),
        ("group-native", "RECOVERING", false),
        ("group-native", "ONLINE", false),
        ("foreign", "ERROR", false),
    ] {
        let member = MysqlGroupMember {
            group_id: group.into(),
            member_id: "remote-member".into(),
            channel: "group_replication_applier".into(),
            observed_at: "2020-01-01T00:00:00.5Z".into(),
            state: state.into(),
            role: None,
            version: None,
        };
        let evidence = row(MysqlGroupReplicationPoint::Member(Box::new(member)));
        assert_eq!(
            DiagnosticOriginalCondition::from_record(&header, &evidence).is_some(),
            expected,
            "{state} in {group}"
        );
    }
}

#[test]
fn replacing_the_observer_namespace_invalidates_its_group_receipt() {
    let mut source = source();
    let CollectionTarget::Shared(target) = &mut source.target else { panic!() };
    target.namespace = NativeIdentity::new("mariadb-server-uid");
    let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { panic!() };
    *member = Some(target.clone());
    assert!(group_replication_context(&source).is_err());
}

#[test]
fn live_and_replayed_group_statistics_cannot_borrow_a_member_position() {
    use crate::{
        facts::{EngineFact, MysqlFact},
        read_adapter::bind_mysql_frozen,
    };
    use culprit_mysql_knowledge::frozen_capture::{FrozenCapture, InstanceCapture};

    let bind = |header: &CollectionDescription| {
        let SourceObservation::Snapshot {
            snapshot,
            scope: Some(EngineFact::Mysql(MysqlFact::GroupReplicationScope { metadata })),
            ..
        } = &header.observation
        else {
            panic!()
        };
        let CollectionTarget::Shared(member) = &header.target else { panic!() };
        let request = CollectionRequest {
            subject: CollectionSubject::Shared { resource: member.clone() },
            selection: CollectionSelection::plain_snapshot(snapshot.dataset),
            budget: CollectionBudget::default(),
        };
        let owner = InstanceCapture {
            member: member.clone(),
            process_epoch: header.partition.native_epoch().unwrap().into(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
        };
        let capture = FrozenCapture::GroupReplication {
            owner,
            metadata: *metadata.clone(),
            points: vec![point()],
            coverage: snapshot.sources.clone(),
        };
        bind_mysql_frozen(capture, &request)
    };
    let mut header = source();
    let live = bind(&header).unwrap();
    assert_eq!(live.description, header);
    assert_eq!(live.records, [row(point())]);
    assert!(!header.replication_samples(&live.records[0]).is_empty());

    let SourceObservation::Snapshot { snapshot, .. } = &mut header.observation else { panic!() };
    snapshot.sources = vec![
        StateSourceCoverage::collected(MYSQL_GROUP_MEMBERS_SOURCE.into(), 1),
        StateSourceCoverage::observed(MYSQL_GROUP_STATISTICS_SOURCE.into(), 0, false),
    ];
    assert!(group_replication_context(&header).is_ok());
    assert!(bind(&header).is_err());
    assert!(!group_point_fits_source(&point(), &header));
    assert!(header.replication_samples(&live.records[0]).is_empty());
}
