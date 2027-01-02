//! Controlled original facts reuse existing native-shaped corpora. They are not runtime/native qualification.
use super::{
    ActivitySessionContext, CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use crate::capture_fixtures::{
    cleanup::{CleanupCase, cleanup_evidence},
    native_failures::native_failure_evidence_cases,
    observations::memory_failure_evidence,
    task_space::task_space_evidence_cases,
};
use culprit_model::{Counter, UnplacedAnswer};
use culprit_model::{
    coverage::{HiddenStart, StateSourceCoverage},
    identity::SessionLifecycle,
    plan::digest,
    time::SourceContinuity,
};
use culprit_mssql::native_failures::extended_events::MSSQL_DATABASE_EVENTS_SOURCE;
use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use culprit_yugabyte_knowledge::{
    evidence::ysql_operational_source,
    long_waits::{LONG_WAITS_SOURCE, LongWait, WaitedFor, YsqlStorageOperation},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticOriginalCase {
    Memory,
    MemoryEmpty,
    MemoryChanged,
    MemoryPool,
    /// The login may not see when the process of the pool was started.
    MemoryPoolWithoutItsStart,
    MysqlError,
    MysqlWarning,
    PostgresFailure,
    MssqlExtendedEvent,
    MssqlRoutineError,
    MssqlDatabaseExtendedEvent,
    Cleanup,
    CleanupEmpty,
    CleanupPartial,
    CleanupDenied,
    Temporary,
    TemporaryZero,
    TemporaryUnknown,
    TemporaryNegativePeer,
    HistoryException,
    HistoryAborted,
    HistoryRegular,
    HistoryUnknown,
    HistoryZero,
    HistoryMultipleFragments,
    HistoryMissingNamespace,
    HistoryUnresolved,
}

pub fn diagnostic_original_evidence(case: DiagnosticOriginalCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use DiagnosticOriginalCase::*;
    let (qualified, _) = cleanup_evidence(CleanupCase::LocalSnapshotProtector);
    if matches!(
        case,
        MysqlError
            | MysqlWarning
            | PostgresFailure
            | MssqlExtendedEvent
            | MssqlRoutineError
            | MssqlDatabaseExtendedEvent
    ) {
        let engine = match case {
            PostgresFailure => culprit_portable_roster::engine_ids::POSTGRES,
            MssqlExtendedEvent | MssqlRoutineError | MssqlDatabaseExtendedEvent => {
                culprit_portable_roster::engine_ids::MSSQL
            }
            _ => culprit_portable_roster::engine_ids::MYSQL,
        };
        let (mut source, mut rows) =
            native_failure_evidence_cases().into_iter().find(|(source, _)| source.target.engine() == engine).unwrap();
        if case == MssqlDatabaseExtendedEvent {
            let mut database = culprit_model::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "azure-events-db",
                "azure-events.database.windows.net",
                1433,
                None,
            );
            database.incarnation = Some("00000000-0000-0000-0000-000000000042".into());
            source.target = CollectionTarget::Database(database);
            source.source = MSSQL_DATABASE_EVENTS_SOURCE.into();
            source.partition = SourcePartition::InstanceLocal {
                member: None,
                epoch: Some(digest(b"controlled-database-xe-session-epoch")),
            };
        } else {
            let CollectionTarget::Shared(owner) = &source.target else { unreachable!() };
            source.partition = SourcePartition::InstanceLocal {
                member: Some(owner.clone()),
                epoch: Some(digest(b"controlled-native-error-process")),
            };
        }
        if case == MysqlWarning {
            for row in &mut rows {
                let TelemetryRecord::Operational(row) = row else { unreachable!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                    culprit_mysql_knowledge::facts::MysqlFact::MysqlErrorLog(row),
                )) = &mut row.body
                else {
                    unreachable!()
                };
                row.priority = "Warning".into();
            }
        }
        if case == MssqlRoutineError {
            rows.truncate(2);
            for (index, row) in rows.iter_mut().enumerate() {
                let TelemetryRecord::Operational(row) = row else { unreachable!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlExtendedEvent(event),
                )) = &mut row.body
                else {
                    unreachable!()
                };
                event.position = index as u32;
                event.kind = if index == 0 {
                    MssqlExtendedEventKind::ErrorReported {
                        number: 2627,
                        severity: 14,
                        state: 1,
                        intercepted: Some(false),
                        user_defined: Some(false),
                    }
                } else {
                    MssqlExtendedEventKind::ErrorReported {
                        number: 1205,
                        severity: 13,
                        state: 51,
                        intercepted: Some(true),
                        user_defined: Some(false),
                    }
                };
                row.key = event.key().unwrap();
            }
            let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
            snapshot.records = rows.len() as u32;
            snapshot.sources[0].records = rows.len() as u32;
        }
        assert!(source.partition_is_consistent());
        assert!(rows.iter().all(TelemetryRecord::is_valid));
        return (source, rows);
    }
    if matches!(
        case,
        HistoryException
            | HistoryAborted
            | HistoryRegular
            | HistoryUnknown
            | HistoryZero
            | HistoryMultipleFragments
            | HistoryMissingNamespace
            | HistoryUnresolved
    ) {
        return history(case, &qualified);
    }
    let (mut source, rows) = match case {
        Memory | MemoryEmpty | MemoryChanged | MemoryPool | MemoryPoolWithoutItsStart => {
            let (mut source, mut rows) = memory_failure_evidence();
            if matches!(case, MemoryPool | MemoryPoolWithoutItsStart) {
                let CollectionTarget::Shared(pool) = &source.target else { unreachable!() };
                let start = qualified.partition.native_epoch().filter(|_| case == MemoryPool);
                source.partition =
                    SourcePartition::InstanceLocal { member: Some(pool.clone()), epoch: start.map(str::to_owned) };
            } else {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &qualified.partition else {
                    unreachable!()
                };
                source.target = CollectionTarget::Shared(member.clone());
                source.partition = qualified.partition.clone();
            }
            if case == MemoryEmpty {
                rows.clear();
            }
            if case == MemoryChanged {
                let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlOutOfMemory(row),
                )) = &mut row.body
                else {
                    unreachable!()
                };
                row.oom_cause = 12;
                row.event_time_without_offset = "2020-01-01T11:00:00.003".into();
            }
            (source, rows)
        }
        Cleanup | CleanupEmpty | CleanupPartial | CleanupDenied => cleanup_evidence(if case == CleanupEmpty {
            CleanupCase::LocalRecoveredHorizon
        } else if case == CleanupDenied {
            CleanupCase::LocalUnavailableHorizon
        } else {
            CleanupCase::LocalSnapshotProtector
        }),
        Temporary | TemporaryZero | TemporaryUnknown | TemporaryNegativePeer => {
            let (mut source, mut rows) = task_space_evidence_cases().remove(0);
            source.partition = qualified.partition.clone();
            for record in &mut rows {
                let TelemetryRecord::Operational(row) = record else { unreachable!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(task),
                )) = &mut row.body
                else {
                    unreachable!()
                };
                // A gigabyte in pages of 8 KiB, from which on it is an incident.
                task.user_allocated_pages = Some(Counter::new(if case == TemporaryZero { 0 } else { 1 << 17 }));
                task.user_deallocated_pages = Some(Counter::new(0));
                task.internal_allocated_pages = if case == TemporaryUnknown { None } else { Some(Counter::new(0)) };
                task.internal_deallocated_pages = Some(Counter::new(0));
            }
            if case == TemporaryNegativePeer {
                let TelemetryRecord::Operational(row) = &mut rows[1] else { unreachable!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(task),
                )) = &mut row.body
                else {
                    unreachable!()
                };
                task.request.as_mut().unwrap().session_context = Some(Box::new(ActivitySessionContext {
                    lifecycle: SessionLifecycle::PoolResetPrelogin,
                    login_age_ms: None,
                    last_request_end_age_ms: None,
                    client_library: None,
                    client_process_id: None,
                    native: None,
                }));
            }
            (source, rows)
        }
        _ => unreachable!(),
    };
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records = rows.len() as u32;
    if matches!(case, Memory | MemoryEmpty | MemoryChanged | MemoryPool | MemoryPoolWithoutItsStart) {
        let answer = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
        let hidden = (case == MemoryPoolWithoutItsStart).then_some(HiddenStart { answer, ran_since: None });
        snapshot.sources[0] = StateSourceCoverage::observed(
            culprit_mssql::read_sources::resources::MEMORY_FAILURES.id.into(),
            rows.len() as u32,
            true,
        )
        .with_hidden_start(hidden);
    }
    if case == CleanupPartial {
        let coverage = snapshot
            .sources
            .iter_mut()
            .find(|coverage| coverage.source == culprit_core::source_id::OPEN_TRANSACTIONS)
            .unwrap();
        *coverage = StateSourceCoverage::observed(coverage.source.clone(), coverage.records, false);
    }
    assert!(source.partition_is_consistent());
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    (source, rows)
}

fn history(
    case: DiagnosticOriginalCase,
    qualified: &CollectionDescription,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use DiagnosticOriginalCase::*;
    let mut fixture = crate::capture_fixtures::page_server_reads::page_server_read_evidence_cases()
        .into_iter()
        .find(|case| case.name == "single_fragment_with_definitions")
        .unwrap();
    let mut source = fixture.source;
    source.source = culprit_mssql::read_sources::query_store::QUERY_STORE.id.into();
    let SourceObservation::QueryHistory(history) = &mut source.observation else { unreachable!() };
    if let Some(catalog) = &mut history.population_catalog {
        catalog.source = source.source.clone();
    }
    history.acquisition_owner = Some(Box::new(NativeReadContext {
        target: source.target.clone(),
        partition: qualified.partition.clone(),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        database_writable: Some(true),
    }));
    let runtime_position =
        fixture.records.iter().position(|record| matches!(record, TelemetryRecord::QueryRuntime(_))).unwrap();
    let TelemetryRecord::QueryRuntime(mut runtime) = fixture.records.remove(runtime_position) else { unreachable!() };
    let mut definitions = fixture.records;
    for definition in &mut definitions {
        match definition {
            TelemetryRecord::QueryDefinition(query) => query.id = query.identity.definition_id(&source).unwrap(),
            TelemetryRecord::PlanDefinition(plan) => {
                plan.id = plan.identity.definition_id(&source).unwrap();
                plan.query_definition_id = Some(plan.identity.query.definition_id(&source).unwrap());
            }
            _ => unreachable!(),
        }
    }
    for reference in [&mut runtime.key.references.query, &mut runtime.key.references.plan].into_iter().flatten() {
        reference.definition_id = definitions.iter().find_map(|definition| match definition {
            TelemetryRecord::QueryDefinition(query) if query.identity.native() == reference.native => {
                Some(query.id.clone())
            }
            TelemetryRecord::PlanDefinition(plan) if plan.identity.native() == reference.native => {
                Some(plan.id.clone())
            }
            _ => None,
        });
        assert!(reference.definition_id.is_some(), "only original matching native definitions close these identities");
    }
    let execution_type = match case {
        HistoryAborted => "3",
        HistoryRegular => "0",
        HistoryUnknown => "2",
        _ => "4",
    };
    if case == HistoryUnknown {
        let SourceObservation::QueryHistory(history) = &mut source.observation else { unreachable!() };
        // This controlled source explicitly retains an unrecognized native value. It must still satisfy
        // its own declared dimension contract; the interpreter does not classify it as a failure.
        history.dimensions.get_mut("execution_type").unwrap().push(execution_type.into());
    }
    runtime.key.native.qualifiers.insert("execution_type".into(), execution_type.into());
    runtime.key.cohort.as_mut().unwrap().qualifiers.insert("execution_type".into(), execution_type.into());
    runtime.executions = Counter::new(if case == HistoryZero { 0 } else { 7 });
    let mut rows = vec![TelemetryRecord::QueryRuntime(runtime.clone())];
    if case == HistoryMultipleFragments {
        runtime.key.native.id = "9999".into();
        runtime.executions = Counter::new(11);
        rows.push(TelemetryRecord::QueryRuntime(runtime));
    }
    if case == HistoryUnresolved {
        for record in &mut rows {
            let TelemetryRecord::QueryRuntime(runtime) = record else { unreachable!() };
            for reference in [&mut runtime.key.references.query, &mut runtime.key.references.plan].into_iter().flatten()
            {
                reference.definition_id = None;
            }
        }
    } else {
        rows.extend(definitions);
    }
    if case == HistoryMissingNamespace {
        let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
        database.incarnation = None;
        let SourceObservation::QueryHistory(history) = &mut source.observation else { unreachable!() };
        history.acquisition_owner.as_mut().unwrap().target = source.target.clone();
    }
    assert!(source.partition_is_consistent());
    (source, rows)
}

/// One database of SQL Server recorded each of these errors once, at this time in UTC. Each of them is enough for an
/// incident of its own, and was over at once.
pub fn mssql_database_errors(numbers: &[u32], at: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = diagnostic_original_evidence(DiagnosticOriginalCase::MssqlDatabaseExtendedEvent);
    let recorded = |(position, number): (u32, &u32)| {
        let mut record = rows[0].clone();
        let TelemetryRecord::Operational(row) = &mut record else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlExtendedEvent(event),
        )) = &mut row.body
        else {
            unreachable!()
        };
        event.position = position;
        event.kind = MssqlExtendedEventKind::ErrorReported {
            number: *number,
            severity: 17,
            state: 1,
            intercepted: None,
            user_defined: None,
        };
        event.timestamp = Some(at.into());
        event.timestamp_utc = MssqlExtendedEventObservation::qualified_timestamp(at);
        assert!(event.is_valid());
        row.key = event.key().unwrap();
        record
    };
    let records = (0..).zip(numbers).map(recorded).collect::<Vec<_>>();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records = records.len() as u32;
    snapshot.sources[0] = StateSourceCoverage::observed(snapshot.sources[0].source.clone(), snapshot.records, true);
    (source, records)
}

pub const YSQL_NODE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A request of session 4711 that waited thirty seconds to change a single row. Its calls say why.
pub fn ysql_long_wait(waited_for: WaitedFor) -> LongWait {
    LongWait {
        node: YSQL_NODE.into(),
        database_oid: 16384,
        query_id: "-42".into(),
        request_id: "12345678-1111-2222-3333-444444444444".into(),
        session_on: None,
        operation: Some(YsqlStorageOperation::Write),
        process: Some(4711),
        first: "2020-01-01T11:58:58Z".into(),
        last: "2020-01-01T11:59:28Z".into(),
        waited_for,
        silent: vec![],
        unasked: Default::default(),
    }
}

/// The row that a read of this window writes about it.
pub fn ysql_long_wait_row(wait: &LongWait, from: &str, until: &str) -> TelemetryRecord {
    let counters = wait.counters(from, until).unwrap();
    TelemetryRecord::Operational(culprit_core::Observation::from_counters(LONG_WAITS_SOURCE, counters).unwrap())
}

/// The storage of the node was slow.
pub fn ysql_storage_wait_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    ysql_long_wait_evidence(&ysql_long_wait(WaitedFor::Storage { node: YSQL_NODE.into(), slow_ms: 30_000 }))
}

/// Another transaction held the row.
pub fn ysql_held_row_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    ysql_long_wait_evidence(&ysql_long_wait(WaitedFor::Row { waited_ms: 30_000 }))
}

pub fn ysql_long_wait_evidence(wait: &LongWait) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let row = ysql_long_wait_row(wait, "2020-01-01T11:55:00Z", "2020-01-01T12:00:00Z");
    let source = CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::YUGABYTE,
            "app",
            "route.invalid",
            5433,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: ysql_operational_source(YSQL_NODE),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(LONG_WAITS_SOURCE.into(), 1)],
        }),
    };
    (source, vec![row])
}
