use super::{
    FocusedRequestResult, MaintenanceProgressSnapshot, StateSourceCoverage, bind_postgres_maintenance,
    bind_yugabyte_maintenance,
};
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation,
    StateSnapshotDescription,
};
use culprit_model::Counter;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, NativeActivityIdentity, NativeIdentity,
    SharedResourceKind, SourceContinuity,
};
use culprit_model::{
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    plan::{DefinitionPayload, REDACTION_VERSION, digest},
};
use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{
        PostgresAnalyzeProgress, PostgresClusterProgress, PostgresIndexBuildProgress,
        PostgresMaintenanceProgressObservation, PostgresMaintenanceWork, PostgresVacuumProgress,
    },
};
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription};
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, SourcePartition};
use culprit_yugabyte_knowledge::{
    evidence::YugabyteFact,
    maintenance_progress::{YsqlIndexBuildProgress, YsqlMaintenanceProgressObservation},
};

mod waits;

fn pg_point(snapshot: &MaintenanceProgressSnapshot) -> &PostgresMaintenanceProgressObservation {
    match &snapshot.observations[0].body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            crate::facts::PostgresFact::MaintenanceProgress(point),
        )) => point,
        _ => panic!(),
    }
}

fn edit_pg_point(
    snapshot: &mut MaintenanceProgressSnapshot,
    f: impl FnOnce(&mut PostgresMaintenanceProgressObservation),
) {
    let row = &mut snapshot.observations[0];
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        crate::facts::PostgresFact::MaintenanceProgress(point),
    )) = &mut row.body
    else {
        panic!()
    };
    f(point);
    if let Ok(key) = point.key() {
        row.key = key;
    }
}

fn base_pg_point() -> PostgresMaintenanceProgressObservation {
    PostgresMaintenanceProgressObservation {
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        actor: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T11:55:00.000000Z".into() },
            request: Some(NativeActivityIdentity { id: "statement".into(), generation: "query-start".into() }),
            transaction: None,
        },
        statement: Some(NativeIdentity::new("native-statement")),
        database_oid: "16384".into(),
        relation_oid: "16420".into(),
        index_oid: Some("0".into()),
        command: MaintenanceCommand::CreateIndex,
        phase: "building index: scanning table".into(),
        work: PostgresMaintenanceWork::IndexBuild {
            progress: Box::new(PostgresIndexBuildProgress {
                blocks_total: Some(Counter::new(9_007_199_254_740_993)),
                blocks_done: Some(Counter::new(0)),
                current_locker_pid: Some("0".into()),
                ..Default::default()
            }),
        },
    }
}

fn snapshot() -> MaintenanceProgressSnapshot {
    let mut context = super::super::native_read_context::tests::read_context();
    context.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "sample",
        "owned.invalid",
        5432,
        None,
    )
    .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else { unreachable!() };
    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    MaintenanceProgressSnapshot {
        source: "pg_stat_progress_create_index".into(),
        context,
        coverage: StateSourceCoverage::observed("pg_stat_progress_create_index".into(), 1, false),
        result: FocusedRequestResult {
            focus: None,
            database_writable: Some(true),
            binding: FocusedRequestBinding::Independent,
            membership: FocusedRequestMembership::Observed,
        },
        observations: vec![bind_postgres_maintenance(base_pg_point(), "pg_stat_progress_create_index").unwrap()],
    }
}

#[test]
fn non_index_work_preserves_command_specific_units_and_native_index_availability() {
    let variants = [
        (
            MaintenanceCommand::Vacuum,
            culprit_postgres_knowledge::maintenance_progress::VACUUM_PROGRESS_SOURCE,
            None,
            PostgresMaintenanceWork::Vacuum {
                progress: Box::new(PostgresVacuumProgress {
                    heap_blks_scanned: Some(Counter::new(9_007_199_254_740_993)),
                    max_dead_tuples: None,
                    max_dead_tuple_bytes: Some(Counter::new(u64::MAX)),
                    dead_tuple_bytes: Some(Counter::new(0)),
                    cost_delay_ms: Some("0".into()),
                    ..Default::default()
                }),
            },
        ),
        (
            MaintenanceCommand::Analyze,
            culprit_postgres_knowledge::maintenance_progress::ANALYZE_PROGRESS_SOURCE,
            None,
            PostgresMaintenanceWork::Analyze {
                progress: Box::new(PostgresAnalyzeProgress {
                    sample_blks_scanned: Some(Counter::new(0)),
                    current_child_table_relid: Some("0".into()),
                    cost_delay_ms: Some("0.25".into()),
                    ..Default::default()
                }),
            },
        ),
        (
            MaintenanceCommand::Cluster,
            culprit_postgres_knowledge::maintenance_progress::CLUSTER_PROGRESS_SOURCE,
            Some("0".into()),
            PostgresMaintenanceWork::Cluster {
                progress: Box::new(PostgresClusterProgress {
                    heap_tuples_written: Some(Counter::new(9_007_199_254_740_993)),
                    ..Default::default()
                }),
            },
        ),
    ];
    let mut keys = Vec::new();
    for (command, source, index_oid, work) in variants {
        let mut input = snapshot();
        input.source = source.into();
        input.coverage.source = source.into();
        input.observations[0].source = source.into();
        edit_pg_point(&mut input, |point| {
            point.command = command;
            point.index_oid = index_oid;
            point.work = work;
        });
        let point = pg_point(&input);
        assert!(point.is_valid());
        keys.push(point.key().unwrap());
        let encoded = serde_json::to_vec(point).unwrap();
        let decoded: PostgresMaintenanceProgressObservation = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(*point, decoded);
        assert!(input.is_valid());
        edit_pg_point(&mut input, |point| point.command = MaintenanceCommand::CreateIndex);
        assert!(!input.is_valid(), "an index command cannot relabel a vacuum/analyze/rewrite population");
    }
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 3, "one request's VACUUM/ANALYZE phases do not collide");
}

#[test]
fn nonfinite_native_delay_and_non_oid_child_references_are_not_valid_progress_evidence() {
    for delay in ["NaN", "inf", "-1", "1e999", ""] {
        let mut input = snapshot();
        edit_pg_point(&mut input, |point| {
            point.command = MaintenanceCommand::Vacuum;
            point.index_oid = None;
            point.work = PostgresMaintenanceWork::Vacuum {
                progress: Box::new(PostgresVacuumProgress { cost_delay_ms: Some(delay.into()), ..Default::default() }),
            };
        });
        assert!(!input.is_valid(), "{delay}");
    }
    let mut input = snapshot();
    edit_pg_point(&mut input, |point| {
        point.command = MaintenanceCommand::Analyze;
        point.index_oid = None;
        point.work = PostgresMaintenanceWork::Analyze {
            progress: Box::new(PostgresAnalyzeProgress {
                current_child_table_relid: Some("9007199254740993".into()),
                ..Default::default()
            }),
        };
    });
    assert!(!input.is_valid(), "a large exact counter is not a PostgreSQL OID");
}

fn focus(snapshot: &MaintenanceProgressSnapshot) -> ActivityRequestFocus {
    let roster = culprit_portable_roster::builtin_roster();
    let point = pg_point(snapshot);
    let mut original = super::super::activity::tests::request("42");
    original.key = point.actor.clone();
    original.statement_identity = point.statement.clone();
    original.scope = ActivityScopeBasis::SessionDatabase;
    let source = CollectionDescription {
        target: snapshot.context.target.clone(),
        partition: snapshot.context.partition.clone(),
        source: "pg_stat_activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: match &snapshot.context.partition {
                SourcePartition::InstanceLocal { epoch, .. } => epoch.clone(),
                _ => None,
            },
            database_writable: snapshot.context.database_writable,
            observed_from: "2020-01-01T11:59:59Z".into(),
            observed_until: "2020-01-01T12:00:00Z".into(),
            at: "2020-01-01T11:59:59.5Z".into(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::ClientBackends,
            native_rows: 1,
            observations: 1,
            coverage: StateSourceCoverage::collected("pg_stat_activity".into(), 1),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "original-activity".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"maintenance fixture"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        &source,
        &capture,
        original.clone().into(),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let parent = DiagnosticEvidenceRef::from_export(&source, &digest(b"original manifest"), &exported, 0).unwrap();
    ActivityRequestFocus {
        parent,
        target: source.target,
        partition: source.partition,
        database_writable: snapshot.context.database_writable,
        source: source.source,
        epoch: snapshot.context.partition.native_epoch().unwrap().into(),
        original_observed_at: "2020-01-01T11:59:59.5Z".into(),
        statement_identity: point.statement.clone().unwrap(),
        original,
    }
}

#[test]
fn exact_phase_counts_and_unknown_native_index_oid_roundtrip_without_percent_or_resource_ownership() {
    let snapshot = snapshot();
    assert!(snapshot.is_valid());
    let point = pg_point(&snapshot);
    assert!(point.relation_reference().is_some());
    assert!(point.index_reference().is_none());
    let encoded = serde_json::to_string(&snapshot).unwrap();
    assert!(encoded.contains("\"9007199254740993\""));
    for absent in ["percent", "allocated_bytes", "owner_sql", "completed_at"] {
        assert!(!encoded.contains(absent));
    }
    assert_eq!(serde_json::from_str::<MaintenanceProgressSnapshot>(&encoded).unwrap(), snapshot);
}

#[test]
fn actor_generation_and_native_objects_change_the_key_while_phase_work_does_not() {
    let point = base_pg_point();
    let key = point.key().unwrap();
    let mut changed = point.clone();
    changed.phase = "waiting for writers before build".into();
    assert_eq!(changed.key().unwrap(), key);
    changed.actor.request.as_mut().unwrap().generation = "later-statement".into();
    assert_ne!(changed.key().unwrap(), key);
    changed = point;
    changed.index_oid = Some("16500".into());
    assert_ne!(changed.key().unwrap(), key);
}

#[test]
fn missing_original_member_never_borrows_the_current_qualified_member() {
    let mut snapshot = snapshot();
    let mut original = focus(&snapshot);
    original.partition = SourcePartition::Target;
    snapshot.result.focus = Some(Box::new(original));
    snapshot.result.binding = FocusedRequestBinding::Matched;
    assert!(!snapshot.is_valid());
    snapshot.result.binding = FocusedRequestBinding::UnverifiedOriginalScope;
    assert!(snapshot.is_valid());
    assert_eq!(snapshot.result.original_reference(), snapshot.result.focus.as_ref().map(|focus| &focus.parent));
}

#[test]
fn exact_original_member_epoch_role_actor_and_statement_are_needed_for_a_matched_point() {
    let mut original = snapshot();
    original.result.focus = Some(Box::new(focus(&original)));
    original.result.binding = FocusedRequestBinding::Matched;
    assert!(original.is_valid());
    for field in ["member", "epoch", "role", "actor", "statement", "future"] {
        let mut changed = original.clone();
        match field {
            "member" => {
                let focus = changed.result.focus.as_mut().unwrap();
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut focus.partition else {
                    unreachable!()
                };
                member.native.id = "another-native-member".into();
            }
            "epoch" => {
                let focus = changed.result.focus.as_mut().unwrap();
                let SourcePartition::InstanceLocal { epoch, .. } = &mut focus.partition else { unreachable!() };
                *epoch = Some("another-process".into());
                focus.epoch = "another-process".into();
            }
            "role" => changed.result.focus.as_mut().unwrap().database_writable = Some(false),
            "actor" => edit_pg_point(&mut changed, |point| {
                point.actor.request.as_mut().unwrap().generation = "recycled".into()
            }),
            "statement" => edit_pg_point(&mut changed, |point| {
                point.statement = Some(NativeIdentity::new("other-statement"));
            }),
            _ => changed.result.focus.as_mut().unwrap().original_observed_at = "2020-01-01T12:00:02Z".into(),
        }
        assert!(!changed.is_valid(), "{field}");
    }
}

#[test]
fn disappearance_and_unavailable_progress_never_become_a_completion_verdict() {
    let mut snapshot = snapshot();
    snapshot.observations.clear();
    snapshot.coverage = StateSourceCoverage::observed(snapshot.source.clone(), 0, false);
    snapshot.result.membership = FocusedRequestMembership::NotObserved;
    assert!(snapshot.is_valid());
    snapshot.result.membership = FocusedRequestMembership::Observed;
    assert!(!snapshot.is_valid());
    snapshot.result.membership = FocusedRequestMembership::Unavailable;
    snapshot.coverage = StateSourceCoverage::unavailable(
        snapshot.source.clone(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    assert!(snapshot.is_valid());
    assert!(!serde_json::to_string(&snapshot).unwrap().contains("completed"));
}

fn ysql_snapshot() -> MaintenanceProgressSnapshot {
    let mut snapshot = snapshot();
    let base = base_pg_point();
    let ysql = YsqlMaintenanceProgressObservation {
        observed_at: base.observed_at,
        actor: base.actor,
        statement: base.statement,
        database_oid: base.database_oid,
        relation_oid: base.relation_oid,
        index_oid: base.index_oid,
        command: base.command,
        phase: base.phase,
        progress: Box::new(YsqlIndexBuildProgress {
            tuples_done: Some(Counter::new(9_007_199_254_740_993)),
            tuples_total_estimate: Some(Counter::new(42)),
        }),
    };
    snapshot.observations = vec![bind_yugabyte_maintenance(ysql, snapshot.source.clone()).unwrap()];
    assert!(!snapshot.is_valid(), "a YSQL point can't belong to a PostgreSQL server");
    snapshot.context.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::YUGABYTE,
        "sample",
        "owned.invalid",
        5433,
        None,
    )
    .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut snapshot.context.partition else {
        unreachable!()
    };
    member.engine = culprit_portable_roster::engine_ids::YUGABYTE;
    member.kind = SharedResourceKind::Node;
    snapshot.context.database_writable = None;
    snapshot.result.database_writable = None;
    snapshot
}

#[test]
fn ysql_backfill_estimates_are_distinct_from_postgresql_phase_heap_work() {
    let mut snapshot = ysql_snapshot();
    assert!(snapshot.is_valid(), "estimates may be lower than completed work; no fraction is inferred");
    snapshot.observations.clear();
    assert!(snapshot.is_valid_read(false));
    snapshot.source = culprit_postgres_knowledge::maintenance_progress::VACUUM_PROGRESS_SOURCE.into();
    snapshot.coverage.source.clone_from(&snapshot.source);
    assert!(!snapshot.is_valid_read(false), "a missing YSQL point cannot claim PostgreSQL's vacuum view");
}

fn source(snapshot: &MaintenanceProgressSnapshot) -> CollectionDescription {
    CollectionDescription {
        target: snapshot.context.target.clone(),
        partition: snapshot.context.partition.clone(),
        source: "postgres-maintenance-progress".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::maintenance_progress(
            StateSnapshotDescription {
                dataset: SnapshotDataset::MaintenanceProgress,
                observed_from: snapshot.context.observed_from.clone(),
                observed_until: snapshot.context.observed_until.clone(),
                records: snapshot.coverage.records,
                sources: vec![snapshot.coverage.clone()],
            },
            Box::new(snapshot.result.clone()),
        ),
    }
}

#[test]
fn the_maintenance_capture_accepts_only_its_declared_route_or_the_covered_view() {
    let point = snapshot();
    let mut capture = source(&point);
    assert!(capture.partition_is_consistent());
    capture.source.clone_from(&point.coverage.source);
    assert!(capture.partition_is_consistent());
    for name in ["private-progress-origin", "pg_stat_progress_copy", "yugabyte-maintenance-progress"] {
        capture.source = name.into();
        assert!(!capture.partition_is_consistent(), "{name}");
    }
    let mut absent = point;
    absent.observations.clear();
    absent.source = culprit_postgres_knowledge::request_work::acquisition::MAINTENANCE_SOURCE.into();
    absent.coverage = StateSourceCoverage::observed(absent.source.clone(), 0, false);
    absent.result.membership = FocusedRequestMembership::NotObserved;
    assert!(source(&absent).partition_is_consistent());
    assert!(absent.is_valid());
}

#[test]
fn a_consistently_relabelled_index_point_cannot_borrow_the_vacuum_coverage() {
    let mut read = snapshot();
    let point = &read.observations[0];
    assert!(read.is_valid());
    assert!(point.maintenance_progress_fits(&source(&read)));

    let vacuum = culprit_postgres_knowledge::maintenance_progress::VACUUM_PROGRESS_SOURCE;
    read.source = vacuum.into();
    read.coverage.source = vacuum.into();
    read.observations[0].source = vacuum.into();
    assert!(pg_point(&read).is_valid(), "the native point itself is unchanged");
    let substituted = source(&read);
    assert!(!read.is_valid(), "a CREATE INDEX result cannot be observed by pg_stat_progress_vacuum");
    assert!(!read.observations[0].maintenance_progress_fits(&substituted));
    assert!(crate::analysis::maintenance_progress::explain(&read, true).is_err());
}

#[test]
fn a_missing_maintenance_row_still_requires_a_declared_native_source() {
    for complete in [true, false] {
        let mut read = snapshot();
        read.observations.clear();
        if complete {
            read.coverage = StateSourceCoverage::observed(read.source.clone(), 0, false);
            read.result.membership = FocusedRequestMembership::NotObserved;
        }
        assert!(read.is_valid_read(complete));
        assert!(source(&read).partition_is_consistent());
        read.source = "pg_stat_progress_copy".into();
        read.coverage.source.clone_from(&read.source);
        assert!(!read.is_valid_read(complete), "COPY is a request-work source, even with no supplied body");
        assert!(!source(&read).partition_is_consistent());
        assert!(crate::analysis::maintenance_progress::explain(&read, complete).is_err());
    }
}

#[test]
fn the_maintenance_route_preserves_its_distinct_native_command_source_and_original_receipt() {
    use culprit_postgres_knowledge::request_work::acquisition::{PostgresProgressFrame, ProgressRead};
    use culprit_protocol::request_work::FocusedRequestRead;
    let mut original = snapshot();
    let focus = focus(&original);
    original.result.focus = Some(Box::new(focus.clone()));
    original.result.binding = FocusedRequestBinding::Matched;
    assert!(original.is_valid());
    let request = crate::telemetry::CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: crate::telemetry::CollectionSelection::focused_request_snapshot(
            SnapshotDataset::MaintenanceProgress,
            focus,
        ),
        budget: Default::default(),
    };
    let read = ProgressRead {
        actor: None,
        sql: None,
        progress: PostgresProgressFrame::Maintenance(FocusedRequestRead {
            context: original.context.clone(),
            coverage: original.coverage.clone(),
            outcome: original.result.outcome(),
            observations: vec![base_pg_point()],
        }),
    };
    let frame = crate::read_adapter::bind_postgres_focused_frame(read, &request).unwrap();
    assert_ne!(frame.description.source, original.coverage.source);
    assert_eq!(serde_json::to_vec(&frame.description).unwrap(), serde_json::to_vec(&source(&original)).unwrap());
    assert_eq!(frame.records, vec![crate::telemetry::TelemetryRecord::Operational(original.observations[0].clone())]);
}

#[test]
fn maintenance_progress_requires_database_scope_on_the_snapshot_export_and_reopened_row() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut input = snapshot();
    let source = source(&input);
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let profile = engine.spec();
    let row = crate::telemetry::TelemetryRecord::Operational(input.observations[0].clone());
    assert!(input.is_valid());
    row.into_export(&source, profile).unwrap().validate_retained_native_row(&source).unwrap();

    input.observations[0].scope = culprit_model::MeasurementScope::Server;
    assert!(!input.is_valid());
    let wrong = crate::telemetry::TelemetryRecord::Operational(input.observations.remove(0));
    let export = wrong.clone().into_export(&source, profile).err().unwrap();
    let reopened = wrong.validate_retained_native_row(&source).unwrap_err();
    assert_eq!(export.diagnostic().unwrap().locator(), Some("telemetry.export.maintenance_progress_matches_source"));
    assert_eq!(reopened.diagnostic().unwrap().locator(), export.diagnostic().unwrap().locator());
}

#[test]
fn source_and_raw_carrier_require_the_same_local_owner_for_complete_positive_or_empty_coverage() {
    for records in [0, 1] {
        let mut point = snapshot();
        point.context.partition = SourcePartition::Target;
        if records == 0 {
            point.observations.clear();
            point.result.membership = FocusedRequestMembership::NotObserved;
        }
        point.coverage = StateSourceCoverage::collected(point.source.clone(), records);
        assert!(!point.is_valid());
        assert!(!source(&point).partition_is_consistent());
        point.coverage = StateSourceCoverage::observed(point.source.clone(), records, false);
        assert!(point.is_valid());
        assert!(source(&point).partition_is_consistent());
    }
}

#[test]
fn empty_and_unread_maintenance_points_still_require_the_declared_engine() {
    for native_rows in [0, 1] {
        let mut point = snapshot();
        point.context.partition = SourcePartition::Target;
        point.observations.clear();
        point.coverage = StateSourceCoverage::observed(point.source.clone(), native_rows, false);
        if native_rows == 0 {
            point.result.membership = FocusedRequestMembership::NotObserved;
        }
        let read_complete = native_rows == 0;
        assert!(point.is_valid_read(read_complete));
        assert!(source(&point).partition_is_consistent());

        point.context.target = culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "sample",
            "owned.invalid",
            1433,
            None,
        )
        .into();
        assert!(point.context.is_valid());
        assert!(!point.is_valid_read(read_complete));
        assert!(!source(&point).partition_is_consistent());
    }
}

#[test]
fn unverified_original_scope_never_bypasses_a_known_target_member_or_role_conflict() {
    let mut point = snapshot();
    point.result.focus = Some(Box::new(focus(&point)));
    point.result.binding = FocusedRequestBinding::UnverifiedOriginalScope;
    assert!(!point.is_valid(), "qualified original cannot be relabeled unverified");
    let original = point.result.focus.as_mut().unwrap();
    original.partition = SourcePartition::Target;
    assert!(point.is_valid());
    point.result.focus.as_mut().unwrap().database_writable = Some(false);
    assert!(!point.is_valid());
    point.result.focus.as_mut().unwrap().database_writable = Some(true);
    point.result.focus.as_mut().unwrap().target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "other",
        "owned.invalid",
        5432,
        None,
    )
    .into();
    assert!(!point.is_valid());
    point.result.focus = None;
    point.result.binding = FocusedRequestBinding::Independent;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &point.context.partition else { unreachable!() };
    point.context.target = CollectionTarget::Shared(member.clone());
    assert!(!point.is_valid(), "native index progress is database scoped");
}

fn private_progress() -> MaintenanceProgressSnapshot {
    let mut point = snapshot();
    point.result.focus = Some(Box::new(focus(&point)));
    point.result.binding = FocusedRequestBinding::Matched;
    let original = point.result.focus.as_mut().unwrap();
    original.original.statement = DefinitionPayload::Available {
        text: "CREATE INDEX ix ON sample(value) WHERE value = 'private-canary'".into(),
        sha256: culprit_model::Digest::sha256(b"CREATE INDEX ix ON sample(value) WHERE value = 'private-canary'"),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
    };
    point
}

fn with_progress(point: MaintenanceProgressSnapshot) -> crate::SnapshotDraft {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    crate::facts::postgres::set_maintenance_progress_read(&mut snapshot, Some(point)).unwrap();
    snapshot
}

#[test]
fn snapshot_sharing_redacts_native_owner_and_original_sql_without_breaking_binding_or_clocks() {
    let roster = culprit_portable_roster::builtin_roster();
    let point = private_progress();
    let snapshot = with_progress(point.clone());
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let retained = shared.maintenance_progress().unwrap();
    assert!(retained.is_valid());
    assert_eq!(retained.context.observed_from, point.context.observed_from);
    assert_eq!(retained.context.observed_until, point.context.observed_until);
    assert_eq!(retained.result.database_writable, point.result.database_writable);
    let body = serde_json::to_string(retained).unwrap();
    assert!(!body.contains("private-canary"));
    assert!(!body.contains("owned.invalid"));
    assert_eq!(
        serde_json::to_string(
            &crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap(),
        serde_json::to_string(&shared).unwrap()
    );
}

#[test]
fn sharing_masks_the_statement_of_a_maintenance_command_and_keeps_it_comparable() {
    let mut yugabyte: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    let progress = ysql_snapshot();
    let source = progress.source.clone();
    let fact = YugabyteFact::MaintenanceProgressRead(Box::new(progress));
    yugabyte.observations.push(crate::Observation::database(source, crate::ObservationBody::Engine(fact.into())));
    let roster = culprit_portable_roster::builtin_roster();
    for mut original in [with_progress(snapshot()), yugabyte] {
        crate::redact::stamp_snapshot_for_test(&mut original);
        let engine = original.server.engine.clone();
        assert!(serde_json::to_string(&original).unwrap().contains("native-statement"), "{engine}");
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        assert!(!serde_json::to_string(&shared).unwrap().contains("native-statement"), "{engine}");
        let row = &shared.maintenance_progress().unwrap().observations[0];
        let statement = row.body.engine_fact().unwrap().maintenance_statement().unwrap();
        assert!(
            culprit_model::RedactionToken::parse(&statement.id).is_ok(),
            "two reads of it no longer match on {engine}: {statement:?}"
        );
    }
}

#[test]
fn sharing_refuses_a_second_progress_singleton_before_either_can_be_published() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original = with_progress(private_progress());
    let duplicate = original
        .observations
        .iter()
        .find(|row| row.body.engine_fact().is_some_and(|fact| fact.maintenance_progress().is_some()))
        .unwrap()
        .clone();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("private-canary"));
    assert!(!wire.contains("owned.invalid"));
    original.observations.push(duplicate);
    assert!(matches!(
        crate::ResolvedSnapshot::resolve(&original, &roster),
        Err(culprit_model::EngineRefusal::InvalidSource)
    ));
    assert!(serde_json::to_string(&original).unwrap().contains("private-canary"));
}

#[test]
fn sharing_validates_a_progress_read_before_discarding_private_sample_fields() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut point = private_progress();
    point.observations[0].key = "unverified-nested-private-key".into();
    assert!(!point.is_valid());
    let original = with_progress(point);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("unverified-nested-private-key"));
    assert!(shared.maintenance_progress().is_none());
    assert!(shared.sources.iter().any(|outcome| outcome.state == culprit_model::SourceState::Unavailable));
}

#[test]
fn a_second_private_identity_on_a_progress_point_is_not_silently_discarded_to_gain_membership() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut point = private_progress();
    assert!(point.is_valid());
    point.observations[0].identity = Some(NativeIdentity::new("table").qualified("server", "private-progress-node"));
    assert!(!point.is_valid());
    let original = with_progress(point);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    assert!(shared.maintenance_progress().is_none());
    assert!(shared.sources.iter().any(|outcome| outcome.state == culprit_model::SourceState::Unavailable));
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-progress-node"));
    assert!(serde_json::to_string(&original).unwrap().contains("private-progress-node"));
}

#[test]
fn sharing_a_valid_progress_row_with_private_labels_preserves_membership() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut point = private_progress();
    point.source = "private-progress-origin".into();
    point.coverage.source = point.source.clone();
    point.observations[0].source = point.source.clone().into();
    assert!(point.is_valid());
    let original = with_progress(point);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let retained = shared.maintenance_progress().unwrap();
    assert!(retained.is_valid());
    assert!(retained.observations[0].identity.is_none());
    assert_eq!(retained.result.membership, FocusedRequestMembership::Observed);
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-progress-"));
    assert!(serde_json::to_string(&original).unwrap().contains("private-progress-origin"));
}
