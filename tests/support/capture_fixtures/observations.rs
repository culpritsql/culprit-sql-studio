use super::{
    CollectionDescription, ExecutionGrantObservation, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use crate::capture_fixtures::{activity_sample, fixture};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    memory_failures::{MemoryFailureJsonDocument, MssqlOutOfMemoryObservation},
    request_work::memory::{ExecutionGrantQueue, ExecutionGrantState, RequestGrantAssociation},
};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_postgres_knowledge::retention::{
    CleanupHorizon, RetentionCoverage, RetentionHorizon, RetentionObservation,
};
use culprit_protocol::{CollectionTarget, SourcePartition};

/// Native retained rows deliberately carry no occurrence, database, session or query identity.
pub fn memory_failure_observation(position: u32) -> MssqlOutOfMemoryObservation {
    let row = MssqlOutOfMemoryObservation {
        position,
        event_time_without_offset: "2020-01-01T10:30:00.003".into(),
        oom_cause: 11,
        oom_cause_desc: "QUERY_MEMORY_GRANTS".into(),
        oom_factor: 10,
        oom_factor_desc: "QUERY_MEM_QUEUE".into(),
        available_physical_memory_mb: i32::MIN,
        process_memory_usage_mb: i32::MAX,
        non_sos_memory_usage_mb: -7,
        committed_memory_target_mb: 0,
        committed_memory_mb: 64,
        allocation_potential_memory_mb: -1,
        initial_job_object_memory_limit_mb: None,
        current_job_object_memory_limit_mb: Some(-1),
        possible_non_sos_leaked_memory_mb: Some(0),
        oom_resource_pools: Some(MemoryFailureJsonDocument::from_raw("null").unwrap()),
        top_memory_clerks: Some(
            MemoryFailureJsonDocument::from_raw(
                r#"[{"clerk_type_name":"native-clerk","page_allocated_mb":-1,"future_member":{"counter":"9007199254740993"}}]"#,
            )
            .unwrap(),
        ),
        top_resource_pools: None,
        possible_leaked_memory_clerks: Some(MemoryFailureJsonDocument::from_raw("{unfinished").unwrap()),
    };
    assert!(row.is_valid());
    row
}

/// A complete read of one retained shared pool buffer does not establish a complete native event history.
pub fn memory_failure_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    let source = culprit_mssql::read_sources::resources::MEMORY_FAILURES.id;
    manifest.source.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("fixture-native-server"),
        native: NativeIdentity::new("fixture-native-pool"),
    });
    manifest.source.source = source.into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures)),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 2,
        sources: vec![StateSourceCoverage::collected(source.into(), 2)],
    });
    let records = (0..2)
        .map(|position| {
            let row = memory_failure_observation(position);
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                source,
                row.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlOutOfMemory(Box::new(row)),
                )),
            ))
        })
        .collect();
    (manifest.source, records)
}

pub fn request_memory_evidence(
    statement: DefinitionPayload,
    associated: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    let source = culprit_core::source_id::CURRENT_REQUEST_MEMORY;
    let mut request = activity_sample();
    let has_statement = statement.is_available();
    request.statement = statement;
    request.client = Some(ActivityClient { application: Some("application-worker".into()), user: None, host: None });
    let grant = ExecutionGrantObservation {
        source: source.into(),
        identity: NativeIdentity::new("61:0").qualified("requested_without_offset", "2020-01-01T10:00:00.003"),
        observed_at: "2020-01-01T12:00:00.000000000Z".into(),
        state: ExecutionGrantState::Granted,
        request_association: if associated {
            RequestGrantAssociation::GenerationChecked
        } else {
            RequestGrantAssociation::MissingRequest
        },
        statement_relationship: if associated && has_statement {
            GrantStatementRelationship::ObservedCurrentStatement
        } else {
            GrantStatementRelationship::Unresolved
        },
        request: associated.then_some(request),
        scope: associated.then_some(culprit_model::MeasurementScope::Database),
        requested_without_offset: "2020-01-01T10:00:00.003".into(),
        granted_without_offset: Some("2020-01-01T10:00:00.006".into()),
        requested_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        required_kibibytes: Some(Counter::new(64)),
        granted_kibibytes: Some(Counter::new(1024)),
        used_kibibytes: Some(Counter::new(0)),
        maximum_used_kibibytes: None,
        ideal_kibibytes: None,
        wait_ms: None,
        timeout_seconds: Some(Counter::new(25)),
        degree_of_parallelism: Some(Counter::new(1)),
        reserved_workers: None,
        used_workers: None,
        maximum_used_workers: None,
        resource: None,
        resource_observation: None,
        workload_group: None,
        workload_group_tempdb: None,
        queue: ExecutionGrantQueue { identity: Some(NativeIdentity::new("3")), ..Default::default() },
        native_properties: [("resource_semaphore_id".into(), "0".into())].into(),
        available_columns: [
            "session_id",
            "request_id",
            "request_time",
            "grant_time",
            "requested_memory_kb",
            "required_memory_kb",
            "granted_memory_kb",
            "used_memory_kb",
            "max_used_memory_kb",
            "ideal_memory_kb",
            "wait_time_ms",
            "timeout_sec",
            "dop",
            "pool_id",
            "group_id",
            "resource_semaphore_id",
            "queue_id",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        native_null_columns: ["max_used_memory_kb", "ideal_memory_kb", "wait_time_ms", "pool_id", "group_id"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    };
    assert!(grant.is_valid());
    let key = grant.key().unwrap();
    let records = vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        source,
        key,
        crate::capture_fixtures::MssqlFact::ExecutionGrant(Box::new(grant)).into(),
    ))];
    manifest.source.source = source.into();
    manifest.source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: manifest.source.target.engine(),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("fixture-logical-database"),
            native: NativeIdentity::new("fixture-native-compute-member"),
        }),
        epoch: Some("fixture-native-process-epoch".into()),
    };
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 1,
        sources: vec![StateSourceCoverage::observed(source.into(), 1, associated)],
    });
    (manifest.source, records)
}

pub fn retention_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let source = "pg_replication_slots";
    let holder = RetentionObservation {
        source: source.into(),
        identity: NativeIdentity::new("replication-slot").qualified("slot_type", "logical"),
        observed_at: "2020-01-01T12:00:00.123456Z".into(),
        scope: culprit_model::MeasurementScope::Server,
        holder: culprit_model::resources::CleanupHolder::ReplicationSlot,
        name: "replication-slot".into(),
        horizons: vec![
            RetentionHorizon {
                protects: vec![CleanupHorizon::Data, CleanupHorizon::Catalog, CleanupHorizon::SharedCatalog],
                native_name: "xmin".into(),
                native_value: "1234".into(),
                transactions_behind: Some(Counter::new(200_000_000)),
            },
            RetentionHorizon {
                protects: vec![CleanupHorizon::Catalog, CleanupHorizon::SharedCatalog],
                native_name: "catalog_xmin".into(),
                native_value: "4321".into(),
                transactions_behind: None,
            },
        ],
        session: None,
        unresolved_session_id: Some("99".into()),
        transaction: None,
        query: None,
        client: Some(ActivityClient { application: Some("replication-worker".into()), user: None, host: None }),
        activity: culprit_model::resources::TransactionActivity::SlotInactive,
        native_state: Some("inactive".into()),
        age_seconds: None,
        database: None,
        code_ownership: PayloadUnavailable::NotCollected,
    };
    assert!(holder.is_valid());
    retention_capture(Some(holder), vec![CleanupHorizon::Data, CleanupHorizon::Catalog], false)
}

pub fn retention_coverage_only_evidence(
    qualified_horizons: Vec<CleanupHorizon>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    retention_capture(None, qualified_horizons, true)
}

fn retention_capture(
    holder: Option<RetentionObservation>,
    qualified_horizons: Vec<CleanupHorizon>,
    complete_scope: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    let CollectionTarget::Database(database) = &mut manifest.source.target else { panic!() };
    database.engine = culprit_portable_roster::engine_ids::POSTGRES;
    let source = "pg_replication_slots";
    let coverage = RetentionCoverage { native_sources: vec![source.into()], qualified_horizons };
    assert!(coverage.is_valid());
    let mut records = vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        RetentionCoverage::SOURCE,
        coverage.key().unwrap(),
        culprit_postgres_knowledge::facts::PostgresFact::RetentionCoverage(Box::new(coverage)).into(),
    ))];
    let native_rows = u32::from(holder.is_some());
    if let Some(holder) = holder {
        records.push(TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            holder.source.clone(),
            holder.key().unwrap(),
            culprit_postgres_knowledge::facts::PostgresFact::Retention(Box::new(holder)).into(),
        )));
    }
    manifest.source.source = "cleanup-holders".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Cleanup,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: native_rows + 1,
        sources: vec![
            StateSourceCoverage::collected(RetentionCoverage::SOURCE.into(), 1),
            StateSourceCoverage::observed(source.into(), native_rows, complete_scope),
        ],
    });
    (manifest.source, records)
}
