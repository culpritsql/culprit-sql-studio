//! Shared controlled canonical facts. No source/native workload or cost qualification is manufactured.
use super::{
    ActivityWait, CollectionDescription, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord,
};
use crate::capture_fixtures::{
    blocking::{BlockingCase, blocking_evidence},
    investigations::memory::request_memory_investigation_fixture,
    storage::{StorageCase, storage_evidence},
};
use culprit_model::Counter;
use culprit_model::{
    ActivityScopeBasis, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::{ActivityClient, DefinitionPayload},
    time::SourceContinuity,
};
use culprit_mssql::{
    operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction},
    resources::space::StoragePopulation,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, CollectionTarget, SourcePartition,
};
pub mod intervals;
use culprit_model::FileKind;
use culprit_model::{MeasurementScope, ResetMarker};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitPipelineCase {
    Exact,
    SingleLifetime,
    Partial,
    #[cfg(test)]
    Denied,
    #[cfg(test)]
    ForeignMember,
    #[cfg(test)]
    Restart,
    ReusedTransaction,
    DecreasedBytes,
    NativeClockBackwards,
    UnknownRole,
    ChangedRole,
    #[cfg(test)]
    UnknownFileBasis,
    LogCapacityDenied,
    FileReplaced,
    #[cfg(test)]
    DuplicateFile,
    MissingActor,
    Postgres17,
    Postgres18,
    MysqlTotals,
}
pub struct CommitPipelineOriginalFixture {
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
}
pub struct CommitPipelineFixture {
    pub originals: Vec<CommitPipelineOriginalFixture>,
}

pub fn commit_pipeline_fixture(case: CommitPipelineCase) -> CommitPipelineFixture {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    if matches!(case, CommitPipelineCase::Postgres17 | CommitPipelineCase::Postgres18 | CommitPipelineCase::MysqlTotals)
    {
        return other_provider(case);
    }
    let fixture = request_memory_investigation_fixture();
    let mut source = fixture.baseline_source;
    // The request fixture uses a compute node. This history follows a single SQL Server
    // instance through activity, cleanup horizons and database file measurements.
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { unreachable!() };
    member.kind = SharedResourceKind::Instance;
    let (files_source, _) = storage_evidence(StorageCase::FileCensus);
    source.target = files_source.target;
    // A same-route catalog fixture alone has no native database generation. Declare the controlled
    // original generation before deriving every endpoint, body identity and immutable row receipt.
    let CollectionTarget::Database(target) = &mut source.target else { unreachable!() };
    target.incarnation = Some("controlled-original-commit-database-generation".into());
    let database = source.target.database().unwrap().database.clone();
    let SourceObservation::Activity { snapshot: header, .. } = &mut source.observation else { unreachable!() };
    header.at = "2020-01-01T12:00:01Z".into();
    header.observed_from = header.at.clone();
    header.observed_until = header.at.clone();
    header.observations = 2;
    header.native_rows = 2;
    header.coverage = StateSourceCoverage::collected(source.source.clone(), 2);
    let TelemetryRecord::Activity(mut victim) = fixture.baseline_record.record else { unreachable!() };
    victim.database = Some(database.clone());
    victim.elapsed_ms = Some(Counter::new(400_000));
    victim.blocking_status = ActivityBlockingStatus::Known;
    victim.waiting_on_lock = Some(false);
    victim.wait = Some(ActivityWait {
        class: None,
        native_type: Some("WRITELOG".into()),
        elapsed_ms: Some(Counter::new(37)),
        owners: vec![],
        resources: None,
        identified_resources: vec![],
    });
    victim.client = Some(ActivityClient {
        application: Some("native-commit-victim".into()),
        user: Some("native-victim-user".into()),
        host: None,
    });
    let mut producer = victim.as_ref().clone();
    producer.key.session.id = "77".into();
    producer.key.session.generation = "2020-01-01T10:00:00".into();
    producer.key.request = None;
    producer.key.transaction = Some("900".into());
    producer.idle = true;
    producer.state = "sleeping".into();
    producer.scope = ActivityScopeBasis::TransactionDatabase;
    producer.open_transactions = Some(1);
    producer.elapsed_ms = None;
    producer.request_counters = None;
    producer.statement_identity = None;
    producer.wait = None;
    producer.client = Some(ActivityClient {
        application: Some("native-log-producer".into()),
        user: Some("native-producer-user".into()),
        host: None,
    });
    // Deliberately readable prior text is not proof of a log-generating/acquiring statement.
    producer.statement = DefinitionPayload::sql_with_grammar(
        "UPDATE previous_operation SET value='commit-private-canary'",
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    );
    let transaction = MssqlCleanupTransaction {
        session: producer.key.session.clone(),
        transaction: NativeActivityIdentity { id: "900".into(), generation: "2020-01-01T13:59:00".into() },
        observed_time_without_offset: "2020-01-01T14:00:00".into(),
        age_seconds: Some(Counter::new(60)),
        program: Some("native-log-producer".into()),
        native_status: Some("sleeping".into()),
        log_record_count: Some(Counter::new(1)),
        log_bytes_used: Some(Counter::new(100)),
        begin_lsn: None,
        row_version_participant: false,
        snapshot_isolation: None,
        transaction_sequence_number: None,
        versioning_age_seconds: None,
    };
    if case == CommitPipelineCase::MissingActor {
        producer.key.transaction = Some("901".into());
    }
    let primary = CommitPipelineOriginalFixture {
        source: source.clone(),
        records: vec![TelemetryRecord::Activity(victim), producer.into()],
    };
    let before = transaction_point(&source, &transaction, "2020-01-01T12:00:00Z");
    let mut changed = transaction;
    changed.observed_time_without_offset = "2020-01-01T14:00:02".into();
    changed.log_bytes_used = Some(Counter::new(116));
    changed.log_record_count = Some(Counter::new(2));
    changed.age_seconds = Some(Counter::new(62));
    if case == CommitPipelineCase::ReusedTransaction {
        changed.transaction.generation = "2020-01-01T14:00:01".into();
        changed.age_seconds = Some(Counter::new(1));
    }
    if case == CommitPipelineCase::DecreasedBytes {
        changed.log_bytes_used = Some(Counter::new(17));
    }
    if case == CommitPipelineCase::NativeClockBackwards {
        changed.observed_time_without_offset = "2020-01-01T13:59:59".into();
        changed.age_seconds = Some(Counter::new(59));
    }
    let mut after = transaction_point(&source, &changed, "2020-01-01T12:00:02Z");
    mutate_after(&mut after, case);
    let storage_case = match case {
        #[cfg(test)]
        CommitPipelineCase::UnknownFileBasis => StorageCase::FileCensusUnknownBasis,
        CommitPipelineCase::LogCapacityDenied => StorageCase::FileCensusLogDenied,
        _ => StorageCase::FileCensus,
    };
    let files_before = files_point(&source, storage_case, false);
    let mut files_after = files_point(&source, storage_case, true);
    mutate_after(&mut files_after, case);
    let replacement = match case {
        CommitPipelineCase::FileReplaced => Some(("2001", Some("new-native-file-generation"))),
        #[cfg(test)]
        CommitPipelineCase::DuplicateFile => Some(("1", None)),
        _ => None,
    };
    if let Some((id, generation)) = replacement {
        for row in &mut files_after.records {
            if let TelemetryRecord::Operational(point) = row
                && let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlDatabaseFile(file),
                )) = &mut point.body
                && file.kind == FileKind::Log
            {
                file.file_id = id.into();
                if let Some(generation) = generation {
                    file.file_guid = Some(generation.into());
                }
                point.key = file.key().unwrap();
            }
        }
    }
    let mut originals = vec![primary, before];
    if case != CommitPipelineCase::SingleLifetime {
        originals.push(after);
    }
    originals.push(files_before);
    if case != CommitPipelineCase::SingleLifetime {
        originals.push(files_after);
    }
    CommitPipelineFixture { originals }
}
fn transaction_point(
    primary: &CollectionDescription,
    point: &MssqlCleanupTransaction,
    at: &str,
) -> CommitPipelineOriginalFixture {
    let row = culprit_core::Observation::sample(
        culprit_core::source_id::OPEN_TRANSACTIONS,
        "oldest-cleanup-transaction",
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlCleanupHorizon(MssqlCleanupHorizon {
                oldest_confirmed: Some(Box::new(point.clone())),
                oldest_unattributed_versioning: None,
            }),
        )),
    );
    let source = CollectionDescription {
        target: primary.target.clone(),
        partition: primary.partition.clone(),
        source: "commit-cleanup-original".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::local_resource(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Cleanup,
                observed_from: at.into(),
                observed_until: at.into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(row.source.to_string(), 1)],
            },
            true,
        ),
    };
    CommitPipelineOriginalFixture { source, records: vec![TelemetryRecord::Operational(row)] }
}
fn files_point(primary: &CollectionDescription, case: StorageCase, after: bool) -> CommitPipelineOriginalFixture {
    let (mut source, mut records) = storage_evidence(case);
    source.target = primary.target.clone();
    source.partition = primary.partition.clone();
    let SourceObservation::Snapshot { snapshot: mut header, .. } = source.observation else { unreachable!() };
    header.observed_from = if after { "2020-01-01T12:00:02Z" } else { "2020-01-01T12:00:00Z" }.into();
    header.observed_until = if after { "2020-01-01T12:00:02.9Z" } else { "2020-01-01T12:00:00.9Z" }.into();
    for record in &mut records {
        let TelemetryRecord::Operational(row) = record else { unreachable!() };
        match &mut row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlDatabaseFile(file),
            )) => {
                file.observed_at = if after { "2020-01-01T12:00:02.5Z" } else { "2020-01-01T12:00:00.5Z" }.into();
                if after && file.kind == FileKind::Log {
                    file.size_pages = Counter::new(48);
                }
            }
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(space),
            )) => {
                // Filegroup aggregates and file rows share their original catalog batch clock.
                // The independent DMV log-space point keeps its separate later native timestamp.
                space.observed_at = match space.population {
                    StoragePopulation::WritableOnlineDataFilegroups => {
                        if after {
                            "2020-01-01T12:00:02.5Z"
                        } else {
                            "2020-01-01T12:00:00.5Z"
                        }
                    }
                    StoragePopulation::DatabaseTransactionLog => {
                        if after {
                            "2020-01-01T12:00:02.75Z"
                        } else {
                            "2020-01-01T12:00:00.75Z"
                        }
                    }
                    _ => unreachable!("the existing file-census fixture has only catalog and DMV-log populations"),
                }
                .into();
            }
            _ => unreachable!(),
        }
    }
    source.observation = SourceObservation::plain_snapshot(header);
    CommitPipelineOriginalFixture { source, records }
}
fn mutate_after(original: &mut CommitPipelineOriginalFixture, case: CommitPipelineCase) {
    match case {
        #[cfg(test)]
        CommitPipelineCase::ForeignMember => {
            if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut original.source.partition {
                member.native.id = "foreign-native-member".into();
            }
        }
        #[cfg(test)]
        CommitPipelineCase::Restart => {
            if let SourcePartition::InstanceLocal { epoch, .. } = &mut original.source.partition {
                *epoch = Some("another-native-process".into());
            }
        }
        CommitPipelineCase::UnknownRole => {
            if let SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::LocalResource { .. }),
                ..
            } = original.source.observation.clone()
            {
                original.source.observation = SourceObservation::plain_snapshot(snapshot);
            }
        }
        CommitPipelineCase::ChangedRole => {
            if let SourceObservation::Snapshot {
                header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
                ..
            } = &mut original.source.observation
            {
                *database_writable = false;
            }
        }
        CommitPipelineCase::Partial => {
            let SourceObservation::Snapshot { snapshot, .. } = &mut original.source.observation else { unreachable!() };
            for coverage in &mut snapshot.sources {
                coverage.state = culprit_model::SourceState::Partial;
                coverage.complete_scope = false;
            }
        }
        #[cfg(test)]
        CommitPipelineCase::Denied => {
            let SourceObservation::Snapshot { snapshot, .. } = &mut original.source.observation else { unreachable!() };
            for coverage in &mut snapshot.sources {
                *coverage = StateSourceCoverage::unavailable(
                    coverage.source.clone(),
                    culprit_model::ErrorCode::PermissionDenied,
                    None,
                );
            }
            snapshot.records = 0;
            original.records.clear();
        }
        _ => {}
    }
}

fn other_provider(case: CommitPipelineCase) -> CommitPipelineFixture {
    let (captured, records) = blocking_evidence(BlockingCase::Matched);
    let (_, result) = captured.observation.focused_blocking_result().unwrap();
    let mut source = CollectionDescription {
        target: result.focus.target.clone(),
        partition: result.focus.partition.clone(),
        source: result.focus.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some(result.focus.epoch.clone()),
            database_writable: Some(true),
            at: "2020-01-01T12:00:01Z".into(),
            observed_from: "2020-01-01T12:00:01Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            scope: MeasurementScope::Database,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected(result.focus.source.clone(), 1),
        }),
    };
    let TelemetryRecord::Activity(mut actor) = records[0].clone() else { unreachable!() };
    actor.waiting_on_lock = Some(false);
    actor.wait.as_mut().unwrap().owners.clear();
    actor.wait.as_mut().unwrap().native_type =
        Some(if case == CommitPipelineCase::Postgres17 { "IO: WALSync" } else { "IO: WalSync" }.into());
    let native_source = if case == CommitPipelineCase::Postgres17 { "pg_stat_wal" } else { "pg_stat_io" };
    let key = if case == CommitPipelineCase::Postgres17 { "wal_sync_time" } else { "fsync_time" };
    if case == CommitPipelineCase::MysqlTotals {
        let database = source.target.database().unwrap();
        source.target = culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MYSQL,
            &database.database,
            "fixture.invalid",
            3306,
            Some("mysql-original-database".into()),
        )
        .into();
        if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition {
            member.engine = culprit_portable_roster::engine_ids::MYSQL;
        }
        actor.wait.as_mut().unwrap().native_type = Some("Waiting for handler commit".into());
        actor.session_context = None;
    }
    let primary =
        CommitPipelineOriginalFixture { source: source.clone(), records: vec![TelemetryRecord::Activity(actor)] };
    let native_source = if case == CommitPipelineCase::MysqlTotals { "global-status" } else { native_source };
    let key = if case == CommitPipelineCase::MysqlTotals { "Innodb_os_log_written" } else { key };
    let unit = if case == CommitPipelineCase::MysqlTotals { CounterUnit::Bytes } else { CounterUnit::Milliseconds };
    let mut sample = NativeCounterSample::gauge(key, 0, unit, MeasurementScope::Server, native_source, key);
    sample.nature = CounterNature::Cumulative;
    sample.reset = ResetMarker::Unknown;
    let mut set = NativeCounterSet {
        identity: NativeIdentity::new(native_source),
        scope: MeasurementScope::Server,
        counters: vec![sample],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    if case == CommitPipelineCase::Postgres18 {
        set.properties.insert("object".into(), "wal".into());
        set.properties.insert("backend_type".into(), "client backend".into());
    }
    let row = culprit_core::Observation::sample(
        native_source,
        set.key().unwrap(),
        culprit_core::ObservationBody::CounterSet(Box::new(set)),
    );
    let SourcePartition::InstanceLocal { member: Some(owner), .. } = &source.partition else { unreachable!() };
    let context = CommitPipelineOriginalFixture {
        source: CollectionDescription {
            target: CollectionTarget::Shared(owner.clone()),
            partition: source.partition.clone(),
            source: "commit-instance-original".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:02Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(row.source.to_string(), 1)],
            }),
        },
        records: vec![TelemetryRecord::Operational(row)],
    };
    CommitPipelineFixture { originals: vec![primary, context] }
}
