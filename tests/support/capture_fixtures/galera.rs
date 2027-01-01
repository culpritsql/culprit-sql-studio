//! One original MariaDB node corpus for all offline consumers, without a provider/native qualification claim.
use super::{
    CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord, replication::reads_a_cluster_member,
};
use culprit_core::telemetry::NativeDataset;
pub use culprit_core::telemetry::fixture::cases::GaleraCase;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_knowledge::galera::MARIADB_GALERA_SOURCE;
use culprit_mysql_knowledge::galera::{MARIADB_GALERA_FIELDS, MariadbGaleraMetadata, MariadbGaleraPoint};
use culprit_mysql_knowledge::replication_reports::galera::GaleraReport;
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{CollectionTarget, SourcePartition};

pub fn galera_evidence(case: GaleraCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let instance = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mariadb-server-uid"),
        native: NativeIdentity::new("iFL88RG7XPipmQ5HOnA9iLqJw6w="),
    };
    let enabled = match case {
        GaleraCase::Disabled => Some(false),
        GaleraCase::UnknownConfiguration => None,
        _ => Some(true),
    };
    let absent = matches!(
        case,
        GaleraCase::Disabled | GaleraCase::UnknownConfiguration | GaleraCase::UnsupportedLayout | GaleraCase::Denied
    );
    let mut point = MariadbGaleraPoint {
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
    };
    if case == GaleraCase::Zero {
        point.receive_queue = Some(Counter::new(0));
        point.send_queue = Some(Counter::new(0));
        point.certification_failures = Some(Counter::new(0));
    }
    if case == GaleraCase::NativeNulls {
        point.receive_queue = None;
        point.certification_failures = None;
        point.ready = None;
    }
    if case == GaleraCase::MissingVariable {
        point.available_variables.retain(|name| name != "wsrep_local_send_queue");
        point.send_queue = None;
    }
    if case == GaleraCase::Disconnected {
        point.connected = Some(false);
        point.ready = Some(false);
        point.component_status = Some("Disconnected".into());
    }
    if case == GaleraCase::NonPrimary {
        point.component_status = Some("Non-Primary".into());
        point.local_state_comment = Some("Donor/Desynced".into());
    }
    let records = if absent {
        Vec::new()
    } else {
        vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            MARIADB_GALERA_SOURCE,
            point.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                culprit_mysql_knowledge::facts::MysqlFact::MariadbGalera(Box::new(point)),
            )),
        ))]
    };
    let coverage = if case == GaleraCase::Disabled {
        StateSourceCoverage::not_applicable(MARIADB_GALERA_SOURCE.into())
    } else if absent {
        StateSourceCoverage::unavailable(
            MARIADB_GALERA_SOURCE.into(),
            if case == GaleraCase::Denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported },
            None,
        )
    } else {
        StateSourceCoverage::observed(
            MARIADB_GALERA_SOURCE.into(),
            1,
            !matches!(case, GaleraCase::Partial | GaleraCase::MissingVariable),
        )
    };
    let description = CollectionDescription {
        target: CollectionTarget::Shared(instance.clone()),
        partition: SourcePartition::InstanceLocal {
            member: Some(instance),
            epoch: Some("private-galera-process-canary".into()),
        },
        source: MARIADB_GALERA_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::Galera)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: records.len() as u32,
                sources: vec![coverage],
            },
            culprit_mysql_knowledge::facts::MysqlFact::GaleraScope {
                metadata: Box::new(MariadbGaleraMetadata { observed_at: "2020-01-01T00:00:00Z".into(), enabled }),
            },
        ),
    };
    assert!(reads_a_cluster_member(&description));
    for record in &records {
        assert!(
            ExportedRecord::new_in(
                &description,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                record.clone(),
                roster.require(&description.target.engine()).unwrap()
            )
            .is_ok()
        );
    }
    (description, records)
}

/// What the engine's rule makes of the evidence by itself, without a capture, an archive or a scan.
pub fn galera_report(source: &CollectionDescription, records: &[TelemetryRecord]) -> GaleraReport {
    use culprit_core::{ObservationBody, facts::EngineFact};
    use culprit_mysql_knowledge::{
        facts::MysqlFact,
        replication_reports::{MemberRead, MemberRow, galera::explain},
    };
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mysql(MysqlFact::GaleraScope { metadata })),
        ..
    } = &source.observation
    else {
        panic!("a read with the scope of its engine")
    };
    let rows = records.iter().map(|record| {
        let TelemetryRecord::Operational(row) = record else { panic!("only rows of the engine") };
        let ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MariadbGalera(point))) = &row.body else {
            panic!("only rows of the engine")
        };
        MemberRow { source: row.source.as_str(), key: &row.key, point: point.as_ref() }
    });
    explain(MemberRead {
        context: source.snapshot_read_context().unwrap(),
        metadata,
        sources: &snapshot.sources,
        native_rows: snapshot.records,
        observations: &rows.collect::<Vec<_>>(),
        read_complete: true,
    })
    .unwrap()
}
