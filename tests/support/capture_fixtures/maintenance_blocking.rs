//! Controlled, independently sealed maintenance and blocking points share one exact original Activity focus.
use super::{
    ActivityCaptureHeader, ActivityObservation, ActivityWait, CollectionDescription, ExportedRecord,
    FocusedRequestResult, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord,
};
use crate::capture_fixtures::{
    activity::{activity_evidence_cases, activity_observation},
    blocking::{BlockingCase, blocking_evidence},
    fixture,
};
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{FocusedRequestMembership, NativeIdentity},
    plan::DefinitionPayload,
    time::SourceContinuity,
};
use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{
        PostgresIndexBuildProgress, PostgresMaintenanceProgressObservation, PostgresMaintenanceWork,
    },
};
use culprit_protocol::maintenance::MaintenanceDirection;
use culprit_protocol::{ActivityWaitOwner, SourcePartition};

pub use culprit_core::telemetry::fixture::cases::MaintenanceBlockingCase;

pub struct MaintenanceBlockingFixture {
    pub maintenance_source: CollectionDescription,
    pub maintenance_rows: Vec<TelemetryRecord>,
    pub blocking_source: CollectionDescription,
    pub blocking_rows: Vec<TelemetryRecord>,
}

pub fn maintenance_blocking_evidence(case: MaintenanceBlockingCase) -> MaintenanceBlockingFixture {
    let roster = culprit_portable_roster::builtin_roster();
    let base = match case {
        MaintenanceBlockingCase::UnverifiedOriginal | MaintenanceBlockingCase::ChangedCurrentEpoch => {
            BlockingCase::UnverifiedOriginal
        }
        MaintenanceBlockingCase::BlockingUnavailable => BlockingCase::Unavailable,
        MaintenanceBlockingCase::BlockingLimited => BlockingCase::LookupLimited,
        _ => BlockingCase::Matched,
    };
    let (original_closure, original_rows) = blocking_evidence(base);
    let SourceObservation::Activity {
        snapshot: later,
        header: Some(ActivityCaptureHeader::FocusedBlocking { result: closure }),
        ..
    } = &original_closure.observation
    else {
        unreachable!()
    };
    let at = "2020-01-01T12:00:00.5Z";
    let point = PostgresMaintenanceProgressObservation {
        observed_at: at.into(),
        actor: closure.focus.original.key.clone(),
        statement: closure.focus.statement_identity.clone(),
        database_oid: "16384".into(),
        relation_oid: "16420".into(),
        index_oid: Some("16421".into()),
        command: MaintenanceCommand::CreateIndexConcurrently,
        phase: "waiting for writers before build".into(),
        work: PostgresMaintenanceWork::IndexBuild {
            progress: Box::new(PostgresIndexBuildProgress {
                lockers_total: Some(Counter::new(9_007_199_254_740_993)),
                lockers_done: Some(Counter::new(0)),
                current_locker_pid: Some("43".into()),
                ..Default::default()
            }),
        },
    };
    let maintenance_rows = if case == MaintenanceBlockingCase::ProgressUnavailable {
        vec![]
    } else {
        vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            "pg_stat_progress_create_index",
            point.key().unwrap(),
            culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(Box::new(point)).into(),
        ))]
    };
    let coverage = if case == MaintenanceBlockingCase::ProgressUnavailable {
        StateSourceCoverage::unavailable(
            "pg_stat_progress_create_index".into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed("pg_stat_progress_create_index".into(), 1, false)
    };
    let maintenance_source = CollectionDescription {
        target: original_closure.target.clone(),
        partition: original_closure.partition.clone(),
        source: "postgres-maintenance-progress".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_request(
            StateSnapshotDescription {
                dataset: SnapshotDataset::MaintenanceProgress,
                observed_from: at.into(),
                observed_until: at.into(),
                records: maintenance_rows.len() as u32,
                sources: vec![coverage],
            },
            Box::new(FocusedRequestResult {
                focus: Some(Box::new(closure.focus.clone())),
                database_writable: later.database_writable,
                binding: closure.binding,
                membership: if maintenance_rows.is_empty() {
                    FocusedRequestMembership::Unavailable
                } else {
                    FocusedRequestMembership::Observed
                },
            }),
        ),
    };
    let (mut blocking_source, mut blocking_rows) = if case == MaintenanceBlockingCase::MismatchedOriginal {
        blocking_evidence(BlockingCase::UnverifiedOriginal)
    } else {
        (original_closure, original_rows)
    };
    if matches!(case, MaintenanceBlockingCase::LaterDifferentOwner | MaintenanceBlockingCase::SamePidNewGeneration) {
        let [TelemetryRecord::Activity(waiter), TelemetryRecord::Activity(owner)] = blocking_rows.as_mut_slice() else {
            unreachable!()
        };
        if case == MaintenanceBlockingCase::LaterDifferentOwner {
            owner.key.session.id = "44".into();
        }
        owner.key.session.generation = "2020-01-01T11:00:44.000000Z".into();
        waiter.wait.as_mut().unwrap().owners = vec![ActivityWaitOwner::Session {
            id: owner.key.session.id.clone(),
            generation: Some(owner.key.session.generation.clone()),
        }];
    }
    if case == MaintenanceBlockingCase::ChangedCurrentEpoch {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut blocking_source.partition else { unreachable!() };
        *epoch = Some("different-current-native-process".into());
        let SourceObservation::Activity { snapshot, .. } = &mut blocking_source.observation else { unreachable!() };
        snapshot.epoch = epoch.clone();
    }
    assert!(maintenance_source.partition_is_consistent());
    assert!(blocking_source.partition_is_consistent());
    for (source, rows) in [(&maintenance_source, &maintenance_rows), (&blocking_source, &blocking_rows)] {
        for row in rows {
            assert!(
                ExportedRecord::new_in(
                    source,
                    &fixture().0.capture,
                    row.clone(),
                    roster.require(&source.target.engine()).unwrap()
                )
                .is_ok()
            );
        }
    }
    MaintenanceBlockingFixture { maintenance_source, maintenance_rows, blocking_source, blocking_rows }
}

/// One original Activity frame carries each independent maintenance blocking direction.
/// Current statement context never establishes which statement acquired a session's locks.
pub fn maintenance_activity_evidence(direction: MaintenanceDirection) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let (mut source, _) = activity_evidence_cases().remove(0);
    let current = |session: &str, sql: &str| {
        let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
        let mut row = activity_observation(DefinitionPayload::sql_with_grammar(sql, grammar));
        row.statement_maintenance = Some(culprit_model::StatementMaintenance::classify_for_grammar(sql, grammar));
        row.key.session.id = session.into();
        row.key.session.generation =
            format!("2020-01-01T07:00:{:02}.1533333", session.parse::<u32>().unwrap_or(0) % 60);
        row.key.request.as_mut().unwrap().generation = format!("native-request-{session}");
        row.statement_identity = Some(NativeIdentity::new(format!("native-statement-{session}")));
        row.waiting_on_lock = Some(false);
        row.wait = None;
        row
    };
    let mut maintenance = current("81", "ALTER INDEX ix ON dbo.orders REBUILD");
    let mut affected = current("82", "SELECT payload FROM dbo.orders WHERE tenant_id=9264");
    let owner = current("83", "UPDATE dbo.orders SET payload=9264 WHERE id=42");
    let lock_wait = |owner: &ActivityObservation| ActivityWait {
        class: None,
        native_type: Some("LCK_M_X".into()),
        elapsed_ms: Some(Counter::new(40_000)),
        owners: vec![ActivityWaitOwner::Session {
            id: owner.key.session.id.clone(),
            generation: Some(owner.key.session.generation.clone()),
        }],
        identified_resources: vec![],
        resources: None,
    };
    let blocking = matches!(direction, MaintenanceDirection::BlockingSession | MaintenanceDirection::Both);
    let waiting = matches!(direction, MaintenanceDirection::Waiting | MaintenanceDirection::Both);
    if blocking {
        affected.waiting_on_lock = Some(true);
        affected.wait = Some(lock_wait(&maintenance));
    }
    if waiting {
        maintenance.waiting_on_lock = Some(true);
        maintenance.wait = Some(lock_wait(&owner));
    }
    let mut records = vec![TelemetryRecord::from(maintenance)];
    if blocking {
        records.push(affected.into());
    }
    if waiting {
        records.push(owner.into());
    }
    let SourceObservation::Activity { snapshot: native, .. } = &mut source.observation else { unreachable!() };
    native.native_rows = records.len() as u32;
    native.observations = native.native_rows;
    native.coverage = StateSourceCoverage::collected(source.source.clone(), native.native_rows);
    (source, records)
}
