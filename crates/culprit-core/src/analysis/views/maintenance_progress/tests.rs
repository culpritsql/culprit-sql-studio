use super::{FocusedRequestResult, MaintenanceProgressSnapshot, explain, t};
use crate::facts::EngineFact;
use culprit_model::Counter;
use culprit_model::DatabaseIdentity;
use culprit_model::coverage::SourceState;
use culprit_model::format;
use culprit_model::{
    ActivityKey, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    identity::{
        FocusedRequestBinding, FocusedRequestMembership, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    },
};
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand,
    maintenance_progress::{
        PostgresIndexBuildProgress, PostgresMaintenanceProgressObservation, PostgresMaintenanceWork,
    },
};
use culprit_protocol::{NativeReadContext, SourcePartition};
use culprit_yugabyte_knowledge::maintenance_progress::{YsqlIndexBuildProgress, YsqlMaintenanceProgressObservation};

mod waits;

fn pg_point() -> PostgresMaintenanceProgressObservation {
    PostgresMaintenanceProgressObservation {
        observed_at: "2026-11-15T10:00:00.5Z".into(),
        actor: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "backend".into() },
            request: Some(NativeActivityIdentity { id: "statement".into(), generation: "request".into() }),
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
                blocks_done: Some(Counter::new(9_007_199_254_740_993)),
                blocks_total: None,
                current_locker_pid: Some("91".into()),
                ..Default::default()
            }),
        },
    }
}

fn mutate_pg(input: &mut MaintenanceProgressSnapshot, f: impl FnOnce(&mut PostgresMaintenanceProgressObservation)) {
    let crate::ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(obs))) =
        &mut input.observations[0].body
    else {
        panic!()
    };
    f(obs);
    if let Ok(key) = obs.key() {
        input.observations[0].key = key;
    }
}

fn snapshot() -> MaintenanceProgressSnapshot {
    let source = "pg_stat_progress_create_index";
    MaintenanceProgressSnapshot {
        source: source.into(),
        context: NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "shop",
                "fixture.invalid",
                5432,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::POSTGRES,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("native-cluster"),
                    native: NativeIdentity::new("native-member"),
                }),
                epoch: Some("native-process".into()),
            },
            observed_from: "2026-11-15T10:00:00Z".into(),
            observed_until: "2026-11-15T10:00:01Z".into(),
            database_writable: Some(true),
        },
        coverage: StateSourceCoverage::observed(source.into(), 1, false),
        result: FocusedRequestResult {
            focus: None,
            database_writable: Some(true),
            binding: FocusedRequestBinding::Independent,
            membership: FocusedRequestMembership::Observed,
        },
        observations: vec![crate::Observation::engine_sample(
            source,
            pg_point().key().unwrap(),
            culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(Box::new(pg_point())).into(),
        )],
    }
}

#[test]
fn progress_entries_require_a_validated_work_kind_and_keep_the_original_database_identity() {
    let point = pg_point();
    let expected_key = culprit_protocol::capture_digest(&(
        &point.actor,
        &point.database_oid,
        &point.relation_oid,
        &point.index_oid,
        point.command,
        point.work.kind(),
    ))
    .unwrap();
    let entry_of =
        |point: &PostgresMaintenanceProgressObservation| -> culprit_model::Result<crate::MaintenanceProgressEntry> {
            point.entry()
        };
    let entry = entry_of(&point).unwrap();
    assert_eq!(entry.observation_key, expected_key);
    assert_eq!(
        entry.relation,
        Some(NativeIdentity::new(&point.relation_oid).qualified("database_oid", &point.database_oid))
    );
    assert!(entry.index.is_none());

    let mut invalid_command = point.clone();
    invalid_command.command = MaintenanceCommand::Vacuum;
    assert!(entry_of(&invalid_command).is_err());
    let mut missing_index = point;
    missing_index.index_oid = None;
    assert!(entry_of(&missing_index).is_err());
}

#[test]
fn exact_phase_counts_and_unqualified_locker_pid_do_not_become_resource_or_owner_claims() {
    let report = explain(&snapshot(), true).unwrap();
    let entry = &report.entries[0];
    assert_eq!(entry.metrics[0].text.as_deref(), Some(format::digits("9007199254740993".into()).as_str()));
    assert!(entry.index.is_none());
    assert!(report.limitations.contains(&t!("view.maintenance_progress.limit.locker")));
    assert_eq!(entry.actor.session.id, "42");
    let json = serde_json::to_value(&report).unwrap();
    for missing in ["owner_sql", "resource_bytes", "completed_at", "percent"] {
        assert!(json.get(missing).is_none() && json["entries"][0].get(missing).is_none(), "{missing}");
    }
}

fn ysql_snapshot() -> MaintenanceProgressSnapshot {
    let mut input = snapshot();
    input.context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::YUGABYTE, "shop", "fixture.invalid", 5433, None)
            .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut input.context.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::YUGABYTE;
    member.kind = SharedResourceKind::Node;
    input.context.database_writable = None;
    input.result.database_writable = None;
    let base = pg_point();
    let ysql = YsqlMaintenanceProgressObservation {
        observed_at: base.observed_at,
        actor: base.actor,
        statement: base.statement,
        database_oid: base.database_oid,
        relation_oid: base.relation_oid,
        index_oid: base.index_oid,
        command: base.command,
        phase: "waiting for writers before build".into(),
        progress: Box::new(YsqlIndexBuildProgress {
            tuples_done: Some(Counter::new(9_007_199_254_740_993)),
            tuples_total_estimate: Some(Counter::new(42)),
        }),
    };
    input.observations = vec![crate::Observation::engine_sample(
        input.source.as_str(),
        ysql.key().unwrap(),
        culprit_yugabyte_knowledge::evidence::YugabyteFact::MaintenanceProgress(Box::new(ysql)).into(),
    )];
    input
}

#[test]
fn ysql_table_backfill_estimate_is_not_a_postgresql_heap_fraction() {
    let input = ysql_snapshot();
    let ysql_key = input.observations[0].key.clone();
    assert_ne!(ysql_key, pg_point().key().unwrap());
    let report = explain(&input, true).unwrap();
    assert_eq!(report.entries[0].observation_key, ysql_key);
    assert!(report.entries[0].wait.is_none());
    assert_eq!(report.entries[0].explanation, t!("view.maintenance_progress.entry.ysql"));
    assert_eq!(report.entries[0].metrics.len(), 2);
    assert_eq!(report.entries[0].metrics[0].text.as_deref(), Some(format::digits("9007199254740993".into()).as_str()));
    assert!(report.limitations.contains(&t!("view.maintenance_progress.limit.ysql")));
    assert!(report.entries[0].metrics.iter().all(|metric| matches!(metric.unit, culprit_model::Unit::Text)));
}

#[test]
fn a_shared_report_checks_a_running_index_build_and_cuts_its_passwords_on_both_engines() {
    use culprit_yugabyte_knowledge::evidence::YugabyteFact;
    let secret = "password=hunter2";
    let grammar = culprit_postgres_portable::PROFILE.grammar;
    for (engine, mut read) in [
        (culprit_portable_roster::engine_ids::POSTGRES, snapshot()),
        (culprit_portable_roster::engine_ids::YUGABYTE, ysql_snapshot()),
    ] {
        match &mut read.observations[0].body {
            crate::ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(point))) => {
                point.statement = Some(NativeIdentity::new(secret));
            }
            crate::ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(point))) => {
                point.statement = Some(NativeIdentity::new(secret));
            }
            other => panic!("{other:?}"),
        }
        let source = read.source.clone();
        let mut fact = if engine == culprit_portable_roster::engine_ids::POSTGRES {
            EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(Box::new(read)))
        } else {
            EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(Box::new(read)))
        };
        let mut labels = crate::redact::SourceLabels::for_test(&engine);
        assert!(
            fact.redact_maintenance_progress_for_sharing("another-read", grammar, &mut labels).is_err(),
            "{engine}"
        );
        assert!(serde_json::to_string(&fact).unwrap().contains(secret), "{engine}");
        fact.redact_maintenance_progress_for_sharing(&source, grammar, &mut labels).unwrap();
        assert!(!serde_json::to_string(&fact).unwrap().contains("hunter2"), "{engine}");
    }
}

#[test]
fn warehouse_gaps_preserve_native_roster_and_positive_membership_without_a_fabricated_row() {
    let mut input = snapshot();
    input.observations.clear();
    let report = explain(&input, false).unwrap();
    assert_eq!(report.native_rows, 1);
    assert_eq!(report.observed_rows, 0);
    assert_eq!(report.membership, FocusedRequestMembership::Observed);
    assert!(report.entries.is_empty());
    assert!(report.limitations.iter().any(|text| text.contains("readback")));
    assert!(explain(&input, true).is_err());
}

#[test]
fn missing_progress_and_unavailable_source_are_distinct_from_completion() {
    let mut input = snapshot();
    input.observations.clear();
    input.coverage = StateSourceCoverage::observed(input.source.clone(), 0, false);
    input.result.membership = FocusedRequestMembership::NotObserved;
    let absent = explain(&input, true).unwrap();
    assert!(absent.summary.contains("does not establish completion"));
    input.coverage =
        StateSourceCoverage::unavailable(input.source.clone(), culprit_model::error::ErrorCode::PermissionDenied, None);
    input.result.membership = FocusedRequestMembership::Unavailable;
    let unavailable = explain(&input, true).unwrap();
    assert_eq!(unavailable.source_state, SourceState::Unavailable);
    assert_ne!(absent.summary, unavailable.summary);
}

#[test]
fn native_null_counters_are_omitted_and_zero_remains_a_recorded_value() {
    let mut input = snapshot();
    mutate_pg(&mut input, |obs| {
        let PostgresMaintenanceWork::IndexBuild { progress } = &mut obs.work else { panic!() };
        **progress = PostgresIndexBuildProgress { blocks_done: Some(Counter::new(0)), ..Default::default() };
    });
    let report = explain(&input, true).unwrap();
    assert_eq!(report.entries[0].metrics.len(), 1);
    assert_eq!(report.entries[0].metrics[0].text.as_deref(), Some("0"));
}

#[test]
fn future_phase_clock_and_inconsistent_native_counts_are_rejected() {
    let mut input = snapshot();
    mutate_pg(&mut input, |obs| obs.observed_at = "2026-11-15T10:00:02Z".into());
    assert!(explain(&input, true).is_err());
    input = snapshot();
    input.coverage.records = 0;
    assert!(explain(&input, false).is_err());
}
