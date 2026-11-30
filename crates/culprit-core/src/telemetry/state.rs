//! Point observations retain native facts and per-source coverage, independently of displayed wording.
use super::*;
use crate::{FileKind, FileScope, SourceState, operations::SequenceCapacity};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum SnapshotDataset {
    StatementCounters,
    RuntimeDistributions,
    StatementDefinitions,
    Sequences,
    Cleanup,
    Cdc,
    ChangeFeed,
    BackupHistory,
    ColumnstoreRowgroups,
    TableMemory,
    GroupReplication,
    Galera,
    FullTextPopulations,
    Operational,
    NumaNodes,
    ProcessCpu,
    DatabasePerformanceCounters,
    SuspectPages,
    HyperscaleLogComponents,
    WaitCounters,
    Replication,
    Settings,
    PlanCacheSummary,
    CacheEntryMemory,
    Tuning,
    StatementGrants,
    CurrentRequestMemory,
    CurrentRequestWork,
    SessionMemory,
    PageWaitTargets,
    PageWaitWriters,
    PageTaskHolders,
    TaskSpace,
    TransactionMetadata,
    ReadableSecondaryRecovery,
    MemoryFailures,
    NativeFailures,
    Jobs,
    IndexOperations,
    Tables,
    ForeignKeys,
    Columns,
    Statistics,
    Indexes,
    CheckConstraints,
    MissingIndexes,
    QueryCompilation,
    CompilerAdmission,
    WorkerStarvation,
    CurrentExecutionProfile,
    MaintenanceProgress,
    CachedRuntime,
    Objects,
    Triggers,
    Partitions,
    CachedDefinitions,
    RetainedPlans,
}
impl SnapshotDataset {
    /// Existing native SQL Server catalog profiles can retain an exact local database acquisition owner.
    /// This is data-shape eligibility, not live platform, permission, role or source admission.
    pub fn is_mssql_database_catalog(self) -> bool {
        matches!(
            self,
            Self::Tables
                | Self::Indexes
                | Self::IndexOperations
                | Self::Partitions
                | Self::Columns
                | Self::Statistics
                | Self::ForeignKeys
                | Self::CheckConstraints
                | Self::Objects
                | Self::Triggers
                | Self::MissingIndexes
        )
    }
    pub fn stream(self) -> TelemetryStream {
        self.streams()[0]
    }
    pub fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::StatementCounters
            | Self::RuntimeDistributions
            | Self::Sequences
            | Self::Cleanup
            | Self::Cdc
            | Self::ChangeFeed
            | Self::BackupHistory
            | Self::ColumnstoreRowgroups
            | Self::TableMemory
            | Self::GroupReplication
            | Self::Galera
            | Self::FullTextPopulations
            | Self::Operational
            | Self::ProcessCpu
            | Self::NumaNodes
            | Self::DatabasePerformanceCounters
            | Self::SuspectPages
            | Self::HyperscaleLogComponents
            | Self::PlanCacheSummary
            | Self::CacheEntryMemory
            | Self::StatementGrants
            | Self::CurrentRequestMemory
            | Self::CurrentRequestWork
            | Self::SessionMemory
            | Self::PageWaitTargets
            | Self::PageWaitWriters
            | Self::PageTaskHolders
            | Self::TaskSpace
            | Self::TransactionMetadata
            | Self::ReadableSecondaryRecovery
            | Self::MemoryFailures
            | Self::NativeFailures
            | Self::Jobs
            | Self::IndexOperations
            | Self::Tables
            | Self::Statistics
            | Self::Indexes
            | Self::MissingIndexes
            | Self::QueryCompilation
            | Self::WorkerStarvation
            | Self::CurrentExecutionProfile
            | Self::CompilerAdmission
            | Self::MaintenanceProgress
            | Self::CachedRuntime => &[TelemetryStream::OperationalSamples],
            Self::WaitCounters => &[TelemetryStream::WaitCounterSamples],
            Self::Replication => &[TelemetryStream::ReplicationSamples],
            Self::Settings => &[TelemetryStream::SettingObservations],
            Self::Tuning => &[TelemetryStream::TuningObservations],
            Self::StatementDefinitions
            | Self::ForeignKeys
            | Self::Columns
            | Self::CheckConstraints
            | Self::Objects
            | Self::Triggers
            | Self::Partitions
            | Self::CachedDefinitions
            | Self::RetainedPlans => &[TelemetryStream::ObjectDefinitions],
        }
    }
}

/// Declares admissible native sources before a paged read knows its final counts or observation end.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct PagedSnapshotDescription {
    pub dataset: SnapshotDataset,
    pub observed_from: String,
    pub sources: Vec<String>,
}
impl PagedSnapshotDescription {
    pub fn is_valid(&self) -> bool {
        let mut names = std::collections::BTreeSet::new();
        !self.sources.is_empty()
            && self.sources.len() <= 128
            && self.sources.iter().all(|name| valid_key(name) && names.insert(name))
            && self.observed_from.len() <= 64
            && DateTime::parse_from_rfc3339(&self.observed_from).is_ok()
    }
    pub fn accepts(&self, stream: TelemetryStream, source: &str) -> bool {
        self.dataset.stream() == stream && self.sources.iter().any(|name| name == source)
    }
    pub fn accepts_completion(&self, completion: &StateSnapshotDescription) -> bool {
        self.is_valid()
            && completion.is_valid()
            && self.dataset == completion.dataset
            && canonical_time(&self.observed_from).ok() == canonical_time(&completion.observed_from).ok()
            && self.sources.iter().collect::<std::collections::BTreeSet<_>>()
                == completion.sources.iter().map(|source| &source.source).collect::<std::collections::BTreeSet<_>>()
    }
}

#[cfg(test)]
mod paging_tests {
    use super::*;
    fn source() -> CollectionDescription {
        CollectionDescription {
            partition: crate::telemetry::SourcePartition::Target,
            target: crate::DatabaseIdentity::server(crate::Engine::Mssql, "sample", "fixture.invalid", 1433, None)
                .into(),
            source: "native-paged-state".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::PagedSnapshot(PagedSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: "2020-01-01T00:00:00Z".into(),
                sources: vec!["fixture".into()],
            }),
        }
    }
    fn completion() -> StateSnapshotDescription {
        StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: 2,
            sources: vec![StateSourceCoverage::collected("fixture".into(), 2)],
        }
    }
    #[test]
    fn a_paged_descriptor_admits_only_declared_sources_and_cannot_claim_completed_coverage() {
        let before = source();
        let request = CollectionRequest {
            subject: crate::telemetry::CollectionSubject::Database,
            selection: CollectionSelection::Snapshot { dataset: SnapshotDataset::Operational },
            budget: CollectionBudget::default(),
        };
        assert!(before.matches_request(&request));
        assert!(before.observation.accepts_snapshot_record(TelemetryStream::OperationalSamples, "fixture"));
        assert!(!before.observation.accepts_snapshot_record(TelemetryStream::OperationalSamples, "unexpected"));
        assert!(!before.observation.accepts_snapshot_record(TelemetryStream::SettingObservations, "fixture"));
        assert!(!before.observation.covers_request());
        assert!(!before.observation.matches_file_counts(&[]));
        assert!(before.completed(SourceCompletion::Verified).is_err());
        assert!(before.completed(SourceCompletion::Changed).unwrap().is_none());
    }
    fn local_catalog() -> (CollectionDescription, StateSnapshotDescription, NativeReadContext) {
        let mut original = source();
        let SourceObservation::PagedSnapshot(declared) = &mut original.observation else { panic!() };
        declared.dataset = SnapshotDataset::Tables;
        original.partition = SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::Engine::Mssql,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-server"),
                native: NativeIdentity::new("controlled-member"),
            }),
            epoch: Some(digest(b"controlled-local-database-file-recovery-process")),
        };
        let mut snapshot = completion();
        snapshot.dataset = SnapshotDataset::Tables;
        let execution = NativeReadContext {
            target: original.target.clone(),
            partition: original.partition.clone(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: Some(true),
        };
        assert!(original.partition_is_consistent());
        (original, snapshot, execution)
    }
    #[test]
    fn a_local_catalog_completion_retains_actual_role_bounds_and_exact_local_database_owner() {
        for writable in [true, false] {
            let (original, snapshot, mut execution) = local_catalog();
            execution.database_writable = Some(writable);
            let completed = original
                .completed(SourceCompletion::LocalResource {
                    snapshot: snapshot.clone(),
                    execution: Box::new(execution.clone()),
                })
                .unwrap()
                .unwrap();
            assert!(
                matches!(completed.observation, SourceObservation::LocalResource { database_writable, .. } if database_writable == writable)
            );
            assert_eq!(NativeReadContext::from_snapshot(&completed).unwrap(), execution);
            assert_eq!(completed.target, original.target);
            assert_eq!(completed.partition, original.partition);
            assert!(completed.target.database().unwrap().incarnation.is_none());
        }
    }
    #[test]
    fn malformed_or_unsupported_local_catalog_completion_cannot_supply_native_authority() {
        for case in ["target", "epoch", "member", "node", "role", "start", "end", "dataset", "target-partition"] {
            let (original, mut snapshot, mut execution) = local_catalog();
            match case {
                "target" => {
                    execution.target =
                        crate::DatabaseIdentity::server(crate::Engine::Mssql, "other-db", "fixture.invalid", 1433, None)
                            .into()
                }
                "epoch" => {
                    let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else { panic!() };
                    *epoch = Some(digest(b"other-db-recovery"));
                }
                "member" => {
                    execution.partition = SourcePartition::InstanceLocal {
                        member: None,
                        epoch: Some(digest(b"controlled-local-database-file-recovery-process")),
                    }
                }
                "node" => {
                    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut execution.partition else {
                        panic!()
                    };
                    member.kind = SharedResourceKind::Node;
                }
                "role" => execution.database_writable = None,
                "start" => execution.observed_from = "2019-12-31T23:59:59Z".into(),
                "end" => execution.observed_until = "2020-01-01T00:00:02Z".into(),
                "dataset" => snapshot.dataset = SnapshotDataset::Operational,
                "target-partition" => execution.partition = SourcePartition::Target,
                _ => unreachable!(),
            }
            assert!(
                original
                    .completed(SourceCompletion::LocalResource { snapshot, execution: Box::new(execution) })
                    .is_err(),
                "{case}"
            );
        }
    }
    #[test]
    fn completion_adds_final_counts_and_times_without_changing_source_identity_or_scope() {
        let before = source();
        let completed = before.completed(SourceCompletion::Snapshot(completion())).unwrap().unwrap();
        assert_eq!(before.target, completed.target);
        assert_eq!(before.source, completed.source);
        assert_eq!(before.scoped_id("fixture", &"row").unwrap(), completed.scoped_id("fixture", &"row").unwrap());
        assert!(completed.observation.covers_request());
        for field in ["dataset", "sources", "start", "end", "total"] {
            let mut wrong = completion();
            match field {
                "dataset" => wrong.dataset = SnapshotDataset::Settings,
                "sources" => wrong.sources[0].source = "unexpected".into(),
                "start" => wrong.observed_from = "2019-12-31T23:59:59Z".into(),
                "end" => wrong.observed_until = "2019-12-31T23:59:59Z".into(),
                _ => wrong.records = 3,
            }
            assert!(before.completed(SourceCompletion::Snapshot(wrong)).is_err(), "{field}");
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct StateSourceCoverage {
    pub source: String,
    pub state: SourceState,
    pub records: u32,
    pub complete_scope: bool,
    pub error_code: Option<ErrorCode>,
    pub stopped: Option<CollectionStop>,
}
impl StateSourceCoverage {
    pub fn collected(source: String, records: u32) -> Self {
        Self::observed(source, records, true)
    }
    pub fn observed(source: String, records: u32, complete_scope: bool) -> Self {
        Self {
            source,
            state: if !complete_scope {
                SourceState::Partial
            } else if records == 0 {
                SourceState::Empty
            } else {
                SourceState::Collected
            },
            records,
            complete_scope,
            error_code: None,
            stopped: None,
        }
    }
    pub fn unavailable(source: String, error_code: ErrorCode, stopped: Option<CollectionStop>) -> Self {
        Self {
            source,
            state: SourceState::Unavailable,
            records: 0,
            complete_scope: false,
            error_code: Some(error_code),
            stopped,
        }
    }
    pub fn not_applicable(source: String) -> Self {
        Self {
            source,
            state: SourceState::NotApplicable,
            records: 0,
            complete_scope: false,
            error_code: None,
            stopped: None,
        }
    }
    pub(crate) fn is_valid(&self) -> bool {
        let observed = match self.state {
            SourceState::Collected => self.records > 0 && self.complete_scope,
            SourceState::Empty => self.records == 0 && self.complete_scope,
            SourceState::Partial => !self.complete_scope,
            SourceState::Unavailable | SourceState::NotApplicable => self.records == 0 && !self.complete_scope,
        };
        valid_key(&self.source) && observed && self.records <= 100_000
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct StateSnapshotDescription {
    pub dataset: SnapshotDataset,
    pub observed_from: String,
    pub observed_until: String,
    pub records: u32,
    pub sources: Vec<StateSourceCoverage>,
}
impl StateSnapshotDescription {
    /// Native population coverage is independent of successful capture, ingestion and warehouse readback.
    pub fn coverage_state(&self) -> Result<SourceState> {
        if !self.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let any = |state| self.sources.iter().any(|source| source.state == state);
        let observed = any(SourceState::Collected) || any(SourceState::Empty);
        Ok(if any(SourceState::Partial) || any(SourceState::Unavailable) && observed {
            SourceState::Partial
        } else if any(SourceState::Unavailable) {
            SourceState::Unavailable
        } else if any(SourceState::Collected) {
            SourceState::Collected
        } else if any(SourceState::Empty) {
            SourceState::Empty
        } else {
            SourceState::NotApplicable
        })
    }

    pub fn is_valid(&self) -> bool {
        let mut sources = std::collections::BTreeSet::new();
        !self.sources.is_empty()
            && self.sources.len() <= 128
            && self.observed_from.len() <= 64
            && self.observed_until.len() <= 64
            && self.sources.iter().all(|source| source.is_valid() && sources.insert(&source.source))
            && self.sources.iter().map(|source| u64::from(source.records)).sum::<u64>() == u64::from(self.records)
            && matches!((DateTime::parse_from_rfc3339(&self.observed_from),DateTime::parse_from_rfc3339(&self.observed_until)),(Ok(from),Ok(until)) if from<=until)
    }
    pub fn accepts(&self, stream: TelemetryStream, source_key: &str) -> bool {
        self.dataset.stream() == stream
            && self.sources.iter().any(|source| {
                source.source == source_key && matches!(source.state, SourceState::Collected | SourceState::Partial)
            })
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn description(coverage: StateSourceCoverage) -> StateSnapshotDescription {
        StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: coverage.records,
            sources: vec![coverage],
        }
    }

    #[test]
    fn collected_and_empty_descriptions_cannot_disclaim_complete_native_scope() {
        for records in [0, 1] {
            let mut scope = StateSourceCoverage::collected("native-point".into(), records);
            assert!(description(scope.clone()).is_valid());
            scope.complete_scope = false;
            let native = description(scope);
            assert!(!native.is_valid());
            let decoded: StateSnapshotDescription =
                serde_json::from_value(serde_json::to_value(&native).unwrap()).unwrap();
            assert!(!decoded.is_valid(), "serialization must not repair contradictory source qualification");
        }
    }

    #[test]
    fn positive_empty_and_partial_native_coverage_keep_their_distinct_states() {
        for (records, complete, expected) in [
            (1, true, SourceState::Collected),
            (0, true, SourceState::Empty),
            (1, false, SourceState::Partial),
            (0, false, SourceState::Partial),
        ] {
            let scope = StateSourceCoverage::observed("native-point".into(), records, complete);
            assert_eq!(scope.state, expected);
            let native = description(scope);
            assert!(native.is_valid(), "{records} retained rows, complete_scope={complete}");
            let decoded: StateSnapshotDescription =
                serde_json::from_value(serde_json::to_value(&native).unwrap()).unwrap();
            assert!(decoded.is_valid());
            assert_eq!(decoded.sources[0].state, expected);
            assert_eq!(decoded.sources[0].complete_scope, complete);
        }
    }

    #[test]
    fn completed_states_also_require_their_declared_row_population() {
        for (records, state) in [(0, SourceState::Collected), (1, SourceState::Empty)] {
            let mut coverage = StateSourceCoverage::collected("native-point".into(), records);
            coverage.state = state;
            assert!(!description(coverage).is_valid());
        }
        let mut partial = StateSourceCoverage::observed("native-point".into(), 1, false);
        partial.complete_scope = true;
        assert!(!description(partial).is_valid());
    }

    #[test]
    fn snapshot_coverage_preserves_unavailable_empty_inapplicable_and_mixed_native_populations() {
        let cases = [
            (
                vec![StateSourceCoverage::unavailable("denied".into(), ErrorCode::PermissionDenied, None)],
                SourceState::Unavailable,
            ),
            (vec![StateSourceCoverage::not_applicable("absent-feature".into())], SourceState::NotApplicable),
            (vec![StateSourceCoverage::collected("empty".into(), 0)], SourceState::Empty),
            (vec![StateSourceCoverage::collected("positive".into(), 1)], SourceState::Collected),
            (vec![StateSourceCoverage::observed("partial-empty".into(), 0, false)], SourceState::Partial),
            (
                vec![
                    StateSourceCoverage::collected("positive".into(), 1),
                    StateSourceCoverage::unavailable("denied".into(), ErrorCode::PermissionDenied, None),
                ],
                SourceState::Partial,
            ),
            (
                vec![
                    StateSourceCoverage::collected("empty".into(), 0),
                    StateSourceCoverage::observed("partial-empty".into(), 0, false),
                ],
                SourceState::Partial,
            ),
            (
                vec![
                    StateSourceCoverage::collected("positive".into(), 1),
                    StateSourceCoverage::not_applicable("absent-feature".into()),
                ],
                SourceState::Collected,
            ),
        ];
        for (sources, expected) in cases {
            let mut snapshot = description(sources[0].clone());
            snapshot.records = sources.iter().map(|source| source.records).sum();
            snapshot.sources = sources;
            assert_eq!(snapshot.coverage_state().unwrap(), expected);
        }
        let mut invalid = description(StateSourceCoverage::collected("claimed".into(), 0));
        invalid.sources[0].complete_scope = false;
        assert!(
            invalid.coverage_state().is_err(),
            "contradictory native qualification cannot be summarized as complete"
        );
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum SpaceAllocationKind {
    UserObjects,
    InternalObjects,
    VersionStore,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct SpaceAllocation {
    pub kind: SpaceAllocationKind,
    pub bytes: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct OperationalSpace {
    pub kind: FileKind,
    pub population: StoragePopulation,
    pub observed_at: String,
    pub database: Option<String>,
    pub scope: FileScope,
    pub native_name: Option<String>,
    pub total_bytes: Option<String>,
    pub used_bytes: Option<String>,
    pub limit_bytes: Option<String>,
    pub growth_enabled: Option<bool>,
    pub reuse_wait: Option<String>,
    pub parts: Vec<SpaceAllocation>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MssqlOperationalFact {
    MssqlDatabaseFile(Box<MssqlDatabaseFile>),
    MssqlInstanceResources(Box<MssqlInstanceResourceObservation>),
    MssqlWorkerStarvation(Box<MssqlWorkerStarvationPoint>),
    MssqlCurrentExecutionProfile(Box<MssqlCurrentExecutionProfilePoint>),
    MssqlOutOfMemory(Box<MssqlOutOfMemoryObservation>),
    MssqlExtendedEvent(Box<MssqlExtendedEventObservation>),
    MssqlAgentJob(Box<MssqlAgentJob>),
    MssqlAgentStep(Box<MssqlAgentStep>),
    MssqlAgentHistory(Box<MssqlAgentHistory>),
    MssqlAgentContext(Box<MssqlAgentContext>),
    MssqlCdc(Box<MssqlCdcObservation>),
    MssqlChangeFeed(Box<MssqlChangeFeedObservation>),
    MssqlBackupHistory(Box<MssqlBackupHistoryObservation>),
    MssqlColumnstoreRowgroup(Box<MssqlColumnstoreRowgroup>),
    MssqlTableMemory(Box<MssqlTableMemory>),
    MssqlFullTextPopulation(Box<MssqlFullTextPopulation>),
    MssqlCleanupHorizon(MssqlCleanupHorizon),
    MssqlPersistentVersionStore(Box<MssqlPersistentVersionStore>),
    MssqlStatementGrants(Box<StatementGrantStatistics>),
    MssqlCacheEntryMemory(Box<MssqlCacheEntryMemory>),
    MssqlIndexOperations(Box<MssqlIndexOperations>),
    MssqlTable(Box<MssqlTableSnapshot>),
    MssqlStatistics(Box<MssqlStatisticsSnapshot>),
    MssqlIndex(Box<MssqlIndexSnapshot>),
    MssqlMissingIndex(Box<MssqlMissingIndexSnapshot>),
    MssqlQueryCompilation(Box<MssqlQueryCompilation>),
    HyperscaleLogComponent(Box<HyperscaleLogComponent>),
    MssqlCachedRuntime(Box<CachedStatementRuntime>),
    SuspectPages(Box<MssqlSuspectPageHistory>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresOperationalFact {
    PostgresTransactionMetadata(Box<PostgresTransactionMetadata>),
    PostgresLog(Box<PostgresLogFailureObservation>),
    TimescaleJobState(Box<TimescaleJobState>),
    TimescaleJobRun(Box<TimescaleJobRun>),
    TimescaleContinuousAggregate(Box<TimescaleContinuousAggregate>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MysqlOperationalFact {
    MysqlErrorLog(Box<MysqlErrorLogObservation>),
    MysqlScheduledEvent(Box<MysqlScheduledEvent>),
    MysqlGroupReplication(Box<MysqlGroupReplicationPoint>),
    MariadbGalera(Box<MariadbGaleraPoint>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum YugabyteOperationalFact {
    YsqlTermination(Box<YsqlTerminationObservation>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ClickHouseOperationalFact {
    ClickHouse(Box<ClickHouseObservation>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum OperationalFact {
    Space(OperationalSpace),
    Sequence(SequenceCapacity),
    FileIo(Box<FileIoCounters>),
    Counter(NativeCounterSample),
    CounterSet(Box<NativeCounterSet>),
    CompilerWaiter(Box<CompilerWaiterObservation>),
    MaintenanceProgress(Box<MaintenanceProgressObservation>),
    CurrentRequestWork(Box<CurrentRequestWorkObservation>),
    CatalogCounters(Box<NativeCatalogCounters>),
    Retention(Box<RetentionObservation>),
    RetentionCoverage(RetentionCoverage),
    ExecutionGrant(Box<ExecutionGrantObservation>),
    SessionMemory(Box<SessionMemoryObservation>),
    PageWait(Box<PageWaitObservation>),
    PageWaitWriters(Box<PageWaitWriterObservation>),
    PageTaskHolders(Box<PageTaskHolderObservation>),
    TaskSpace(Box<TaskSpaceObservation>),
    ReadableSecondaryRecovery(Box<ReadableSecondaryRecoveryPoint>),
    StatementCounters(Box<StatementCounterSample>),
    RuntimeDistribution(Box<StatementRuntimeDistribution>),
    DiagnosticRevision(Box<DiagnosticRevision>),
    Queue(QueueSample),
    ConfiguredLogRateLimits(Box<ConfiguredLogRateLimits>),
    DatabaseProperties(Box<DatabasePropertiesObservation>),
    #[serde(untagged)]
    Mssql(MssqlOperationalFact),
    #[serde(untagged)]
    Postgres(PostgresOperationalFact),
    #[serde(untagged)]
    Mysql(MysqlOperationalFact),
    #[serde(untagged)]
    Yugabyte(YugabyteOperationalFact),
    #[serde(untagged)]
    ClickHouse(ClickHouseOperationalFact),
}
impl OperationalFact {
    fn matches_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::Mssql(fact) => match fact {
                MssqlOperationalFact::MssqlCdc(point) => point.key(),
                MssqlOperationalFact::MssqlChangeFeed(point) => point.key(),
                MssqlOperationalFact::MssqlBackupHistory(point) => point.key(),
                MssqlOperationalFact::MssqlColumnstoreRowgroup(point) => point.key(),
                MssqlOperationalFact::MssqlTableMemory(point) => point.key(),
                MssqlOperationalFact::MssqlFullTextPopulation(point) => point.key(),
                MssqlOperationalFact::MssqlWorkerStarvation(point) => point.key(),
                MssqlOperationalFact::MssqlCurrentExecutionProfile(point) => point.key(),
                MssqlOperationalFact::MssqlOutOfMemory(observation) => observation.key(),
                MssqlOperationalFact::MssqlExtendedEvent(observation) => observation.key(),
                MssqlOperationalFact::MssqlAgentJob(point) => point.key(),
                MssqlOperationalFact::MssqlAgentStep(point) => point.key(),
                MssqlOperationalFact::MssqlAgentHistory(point) => point.key(),
                MssqlOperationalFact::MssqlAgentContext(point) => point.key(),
                MssqlOperationalFact::MssqlStatementGrants(grants) => grants.context.identity.key(),
                MssqlOperationalFact::MssqlCacheEntryMemory(entry) => entry.key(),
                MssqlOperationalFact::MssqlIndexOperations(index) => index.identity.key(),
                MssqlOperationalFact::MssqlTable(table) => table.identity.key(),
                MssqlOperationalFact::MssqlStatistics(statistics) => statistics.key(),
                MssqlOperationalFact::MssqlIndex(index) => index.key(),
                MssqlOperationalFact::MssqlMissingIndex(index) => index.key(),
                MssqlOperationalFact::MssqlQueryCompilation(compilation) => compilation.key(),
                MssqlOperationalFact::MssqlDatabaseFile(file) => file.key(),
                MssqlOperationalFact::MssqlInstanceResources(point) => point.key(),
                MssqlOperationalFact::HyperscaleLogComponent(point) => point.key(),
                MssqlOperationalFact::SuspectPages(point) => point.key(),
                MssqlOperationalFact::MssqlCachedRuntime(runtime) => runtime.context.identity.key(),
                MssqlOperationalFact::MssqlCleanupHorizon(_) | MssqlOperationalFact::MssqlPersistentVersionStore(_) => {
                    return true;
                }
            },
            Self::Postgres(fact) => match fact {
                PostgresOperationalFact::PostgresTransactionMetadata(observation) => observation.key(),
                PostgresOperationalFact::PostgresLog(observation) => observation.key(),
                PostgresOperationalFact::TimescaleJobState(point) => point.key(),
                PostgresOperationalFact::TimescaleJobRun(point) => point.key(),
                PostgresOperationalFact::TimescaleContinuousAggregate(point) => point.key(),
            },
            Self::Mysql(fact) => match fact {
                MysqlOperationalFact::MysqlGroupReplication(point) => point.key(),
                MysqlOperationalFact::MariadbGalera(point) => point.key(),
                MysqlOperationalFact::MysqlErrorLog(observation) => observation.key(),
                MysqlOperationalFact::MysqlScheduledEvent(point) => point.key(),
            },
            Self::Yugabyte(YugabyteOperationalFact::YsqlTermination(point)) => point.key(),
            Self::ClickHouse(ClickHouseOperationalFact::ClickHouse(point)) => point.identity().key(),
            Self::CounterSet(counters) => counters.key(),
            Self::CompilerWaiter(waiter) => waiter.key(),
            Self::MaintenanceProgress(point) => point.key(),
            Self::CurrentRequestWork(point) => point.key(),
            Self::CatalogCounters(counters) => counters.catalog.key(),
            Self::Retention(retainer) => retainer.key(),
            Self::RetentionCoverage(coverage) => coverage.key(),
            Self::ExecutionGrant(grant) => grant.key(),
            Self::SessionMemory(observation) => observation.key(),
            Self::PageWait(observation) => observation.key(),
            Self::PageWaitWriters(observation) => observation.key(),
            Self::PageTaskHolders(observation) => observation.key(),
            Self::TaskSpace(observation) => observation.key(),
            Self::ReadableSecondaryRecovery(point) => point.key(),
            Self::StatementCounters(counters) => counters.key(),
            Self::RuntimeDistribution(observation) => observation.key(),
            Self::DiagnosticRevision(revision) => Ok(revision.id.clone()),
            Self::ConfiguredLogRateLimits(point) => point.key(),
            Self::DatabaseProperties(point) => point.key(),
            Self::Space(_) | Self::Sequence(_) | Self::FileIo(_) | Self::Counter(_) | Self::Queue(_) => return true,
        };
        expected.is_ok_and(|expected| expected == key)
    }
    pub(super) fn redact(&mut self, engine: crate::Engine) {
        match self {
            Self::CompilerWaiter(waiter) => waiter.request.redact(engine),
            Self::CatalogCounters(counters) => counters.catalog.redact(engine),
            Self::ExecutionGrant(grant) => grant.redact(engine),
            Self::SessionMemory(_) => {}
            Self::PageWait(observation) => observation.redact(engine),
            Self::PageWaitWriters(observation) => observation.redact(engine),
            Self::PageTaskHolders(observation) => observation.redact(engine),
            Self::TaskSpace(observation) => observation.redact(engine),
            Self::ReadableSecondaryRecovery(point) => point.redact(),
            Self::CurrentRequestWork(observation) => observation.redact(),
            Self::ConfiguredLogRateLimits(_)
            | Self::DatabaseProperties(_)
            | Self::Space(_)
            | Self::Sequence(_)
            | Self::FileIo(_)
            | Self::Counter(_)
            | Self::StatementCounters(_)
            | Self::RuntimeDistribution(_)
            | Self::MaintenanceProgress(_)
            | Self::DiagnosticRevision(_)
            | Self::CounterSet(_)
            | Self::Retention(_)
            | Self::RetentionCoverage(_)
            | Self::Queue(_) => {}
            Self::Mssql(fact) => match fact {
                MssqlOperationalFact::MssqlWorkerStarvation(point) => {
                    for request in &mut point.requests {
                        request.observation.redact(engine);
                    }
                }
                MssqlOperationalFact::MssqlIndex(index) => index.redact(engine),
                MssqlOperationalFact::MssqlExtendedEvent(observation) => observation.redact(),
                MssqlOperationalFact::MssqlCacheEntryMemory(entry) => entry.redact(engine),
                MssqlOperationalFact::MssqlCurrentExecutionProfile(point) => point.redact(),
                MssqlOperationalFact::MssqlStatementGrants(grants) => {
                    if let DefinitionPayload::Available { text, .. } = &grants.statement {
                        grants.statement = DefinitionPayload::sql(text, engine);
                    }
                }
                MssqlOperationalFact::MssqlQueryCompilation(compilation) => {
                    if let DefinitionPayload::Available { text, .. } = &compilation.statement {
                        compilation.statement = DefinitionPayload::sql(text, engine);
                    }
                }
                MssqlOperationalFact::MssqlCdc(_)
                | MssqlOperationalFact::MssqlChangeFeed(_)
                | MssqlOperationalFact::MssqlBackupHistory(_)
                | MssqlOperationalFact::MssqlColumnstoreRowgroup(_)
                | MssqlOperationalFact::MssqlTableMemory(_)
                | MssqlOperationalFact::MssqlFullTextPopulation(_)
                | MssqlOperationalFact::HyperscaleLogComponent(_)
                | MssqlOperationalFact::MssqlOutOfMemory(_)
                | MssqlOperationalFact::MssqlInstanceResources(_)
                | MssqlOperationalFact::MssqlDatabaseFile(_)
                | MssqlOperationalFact::MssqlAgentJob(_)
                | MssqlOperationalFact::MssqlAgentStep(_)
                | MssqlOperationalFact::MssqlAgentHistory(_)
                | MssqlOperationalFact::MssqlAgentContext(_)
                | MssqlOperationalFact::MssqlCleanupHorizon(_)
                | MssqlOperationalFact::MssqlPersistentVersionStore(_)
                | MssqlOperationalFact::MssqlIndexOperations(_)
                | MssqlOperationalFact::MssqlTable(_)
                | MssqlOperationalFact::MssqlStatistics(_)
                | MssqlOperationalFact::MssqlMissingIndex(_)
                | MssqlOperationalFact::MssqlCachedRuntime(_)
                | MssqlOperationalFact::SuspectPages(_) => {}
            },
            Self::Postgres(fact) => match fact {
                PostgresOperationalFact::PostgresLog(observation) => observation.redact(),
                PostgresOperationalFact::PostgresTransactionMetadata(observation) => observation.redact(engine),
                PostgresOperationalFact::TimescaleJobState(_)
                | PostgresOperationalFact::TimescaleJobRun(_)
                | PostgresOperationalFact::TimescaleContinuousAggregate(_) => {}
            },
            Self::Mysql(fact) => match fact {
                MysqlOperationalFact::MysqlErrorLog(observation) => observation.redact(),
                MysqlOperationalFact::MysqlScheduledEvent(_)
                | MysqlOperationalFact::MysqlGroupReplication(_)
                | MysqlOperationalFact::MariadbGalera(_) => {}
            },
            Self::Yugabyte(YugabyteOperationalFact::YsqlTermination(_)) => {}
            Self::ClickHouse(ClickHouseOperationalFact::ClickHouse(point)) => {
                if let ClickHouseObservation::QueryFamily(row) = point.as_mut() {
                    row.redact_statement();
                }
            }
        }
    }
    pub fn is_valid(&self) -> bool {
        let name = |value: &str| value.len() <= 2048;
        match self {
            Self::Space(space) => {
                space.population.matches(space.kind, space.scope)
                    && storage::storage_time(&space.observed_at)
                    && space.database.as_deref().is_none_or(storage::storage_name)
                    && space.native_name.as_deref().is_none_or(name)
                    && space.reuse_wait.as_deref().is_none_or(name)
                    && [&space.total_bytes, &space.used_bytes, &space.limit_bytes]
                        .into_iter()
                        .all(|value| value.as_deref().is_none_or(valid_counter))
                    && space.parts.len() <= 16
                    && space.parts.iter().all(|part| part.bytes.as_deref().is_none_or(valid_counter))
                    && space
                        .parts
                        .iter()
                        .enumerate()
                        .all(|(index, part)| !space.parts[..index].iter().any(|previous| previous.kind == part.kind))
            }
            Self::Sequence(sequence) => {
                name(&sequence.name)
                    && sequence.table.as_deref().is_none_or(name)
                    && [&sequence.current, &sequence.increment, &sequence.minimum, &sequence.maximum]
                        .into_iter()
                        .all(|value| value.len() <= 40 && value.parse::<i128>().is_ok())
            }
            Self::FileIo(counters) => counters.is_valid(),
            Self::Counter(counter) => counter.is_valid(),
            Self::StatementCounters(counters) => counters.is_valid(),
            Self::RuntimeDistribution(observation) => observation.is_valid(),
            Self::DiagnosticRevision(revision) => revision.is_valid(),
            Self::CounterSet(counters) => {
                counters.is_valid()
                    && (!cpu_pool_candidate(counters) || MssqlCpuPoolPoint::from_sample(counters).is_ok())
                    && (!cpu_history_candidate(counters) || MssqlCpuHistoryPoint::from_sample(counters).is_ok())
                    && (!resource_governor_candidate(counters)
                        || crate::Engine::Mssql
                            .spec()
                            .performance_counters()
                            .is_some_and(|profile| profile.validate(counters).is_ok()))
                    && (counters.identity.qualifiers.get("kind").map(String::as_str) != Some(MSSQL_PROCESS_CPU_KIND)
                        || MssqlProcessCpuPoint::from_sample(counters).is_ok())
            }
            Self::CompilerWaiter(waiter) => waiter.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::CatalogCounters(counters) => counters.is_valid(),
            Self::Retention(retainer) => retainer.is_valid(),
            Self::RetentionCoverage(coverage) => coverage.is_valid(),
            Self::ExecutionGrant(grant) => grant.is_valid(),
            Self::SessionMemory(observation) => observation.is_valid(),
            Self::PageWait(observation) => observation.is_valid(),
            Self::PageWaitWriters(observation) => observation.is_valid(),
            Self::PageTaskHolders(observation) => observation.is_valid(),
            Self::TaskSpace(observation) => observation.is_valid(),
            Self::ReadableSecondaryRecovery(point) => point.is_valid(),
            Self::Queue(queue) => queue.is_valid(),
            Self::ConfiguredLogRateLimits(point) => point.is_valid(),
            Self::DatabaseProperties(point) => point.is_valid(),
            Self::Mssql(fact) => match fact {
                MssqlOperationalFact::MssqlDatabaseFile(file) => file.is_valid(),
                MssqlOperationalFact::MssqlInstanceResources(point) => point.is_valid(),
                MssqlOperationalFact::SuspectPages(point) => point.is_valid(),
                MssqlOperationalFact::MssqlWorkerStarvation(point) => point.is_valid(),
                MssqlOperationalFact::MssqlCurrentExecutionProfile(point) => point.is_valid(),
                MssqlOperationalFact::MssqlOutOfMemory(observation) => observation.is_valid(),
                MssqlOperationalFact::MssqlExtendedEvent(observation) => observation.is_valid(),
                MssqlOperationalFact::MssqlAgentJob(point) => point.is_valid(),
                MssqlOperationalFact::MssqlAgentStep(point) => point.is_valid(),
                MssqlOperationalFact::MssqlAgentHistory(point) => point.is_valid(),
                MssqlOperationalFact::MssqlAgentContext(point) => point.is_valid(),
                MssqlOperationalFact::MssqlCdc(point) => point.is_valid(),
                MssqlOperationalFact::MssqlChangeFeed(point) => point.is_valid(),
                MssqlOperationalFact::MssqlBackupHistory(point) => point.is_valid(),
                MssqlOperationalFact::MssqlColumnstoreRowgroup(point) => point.is_valid(),
                MssqlOperationalFact::MssqlTableMemory(point) => point.is_valid(),
                MssqlOperationalFact::MssqlFullTextPopulation(point) => point.is_valid(),
                MssqlOperationalFact::MssqlCleanupHorizon(horizon) => horizon.is_valid(),
                MssqlOperationalFact::MssqlPersistentVersionStore(store) => store.is_valid(),
                MssqlOperationalFact::MssqlStatementGrants(grants) => grants.is_valid(),
                MssqlOperationalFact::MssqlCacheEntryMemory(entry) => entry.is_valid(),
                MssqlOperationalFact::MssqlIndexOperations(index) => index.is_valid(),
                MssqlOperationalFact::MssqlTable(table) => table.is_valid(),
                MssqlOperationalFact::MssqlStatistics(statistics) => statistics.is_valid(),
                MssqlOperationalFact::MssqlIndex(index) => index.is_valid(),
                MssqlOperationalFact::MssqlMissingIndex(index) => index.is_valid(),
                MssqlOperationalFact::MssqlQueryCompilation(compilation) => compilation.is_valid(),
                MssqlOperationalFact::HyperscaleLogComponent(point) => point.is_valid(),
                MssqlOperationalFact::MssqlCachedRuntime(runtime) => runtime.is_valid(),
            },
            Self::Postgres(fact) => match fact {
                PostgresOperationalFact::PostgresTransactionMetadata(observation) => observation.is_valid(),
                PostgresOperationalFact::PostgresLog(observation) => observation.is_valid(),
                PostgresOperationalFact::TimescaleJobState(point) => point.is_valid(),
                PostgresOperationalFact::TimescaleJobRun(point) => point.is_valid(),
                PostgresOperationalFact::TimescaleContinuousAggregate(point) => point.is_valid(),
            },
            Self::Mysql(fact) => match fact {
                MysqlOperationalFact::MysqlErrorLog(observation) => observation.is_valid(),
                MysqlOperationalFact::MysqlScheduledEvent(point) => point.is_valid(),
                MysqlOperationalFact::MysqlGroupReplication(point) => point.is_valid(),
                MysqlOperationalFact::MariadbGalera(point) => point.is_valid(),
            },
            Self::Yugabyte(YugabyteOperationalFact::YsqlTermination(point)) => point.is_valid(),
            Self::ClickHouse(ClickHouseOperationalFact::ClickHouse(point)) => point.is_valid(),
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct OperationalObservation {
    pub source: String,
    pub key: String,
    pub fact: OperationalFact,
}
impl OperationalObservation {
    pub fn from_counters(source: impl Into<String>, counters: NativeCounterSet) -> Result<Self> {
        let observation =
            Self { source: source.into(), key: counters.key()?, fact: OperationalFact::CounterSet(Box::new(counters)) };
        if !observation.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(observation)
    }
    pub fn stream(&self) -> TelemetryStream {
        SnapshotDataset::Operational.stream()
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.source)
            && valid_key(&self.key)
            && self.fact.is_valid()
            && self.fact.matches_key(&self.key)
            && match &self.fact {
                OperationalFact::CounterSet(sample) if cpu_pool_candidate(sample) => {
                    self.source == MSSQL_CPU_POOLS_SOURCE
                }
                OperationalFact::CounterSet(sample) if cpu_history_candidate(sample) => {
                    self.source == MSSQL_CPU_HISTORY_SOURCE
                }
                OperationalFact::CounterSet(sample) if numa_node_candidate(sample) => {
                    MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| self.source == point.kind().source())
                }
                OperationalFact::CounterSet(sample) if resource_governor_candidate(sample) => {
                    self.source == crate::source_id::PERFORMANCE_COUNTERS
                }
                OperationalFact::CounterSet(sample)
                    if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) =>
                {
                    self.source == crate::source_id::PROCESSOR_TOPOLOGY
                }
                OperationalFact::ClickHouse(crate::telemetry::ClickHouseOperationalFact::ClickHouse(point)) => {
                    self.source == point.source_name()
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlCdc(point)) => {
                    self.source == point.source()
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlChangeFeed(point)) => {
                    self.source == point.source()
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlBackupHistory(_)) => {
                    self.source == MSSQL_BACKUP_HISTORY_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlColumnstoreRowgroup(_)) => {
                    self.source == MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlTableMemory(_)) => {
                    self.source == MSSQL_TABLE_MEMORY_SOURCE
                }
                OperationalFact::Mysql(crate::telemetry::MysqlOperationalFact::MysqlGroupReplication(point)) => {
                    self.source == point.source()
                }
                OperationalFact::Mysql(crate::telemetry::MysqlOperationalFact::MariadbGalera(point)) => {
                    self.source == point.source()
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlFullTextPopulation(_)) => {
                    self.source == MSSQL_FULL_TEXT_POPULATIONS_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlAgentJob(_)) => {
                    self.source == MSSQL_AGENT_JOBS_SOURCE
                }
                OperationalFact::Mysql(crate::telemetry::MysqlOperationalFact::MysqlScheduledEvent(_)) => {
                    self.source == MYSQL_SCHEDULED_EVENTS_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlAgentStep(_)) => {
                    self.source == MSSQL_AGENT_STEPS_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlAgentHistory(_)) => {
                    self.source == MSSQL_AGENT_HISTORY_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlAgentContext(_)) => {
                    self.source == MSSQL_AGENT_CONTEXT_SOURCE
                }
                OperationalFact::Postgres(crate::telemetry::PostgresOperationalFact::TimescaleJobState(_)) => {
                    self.source == TIMESCALE_JOBS_SOURCE
                }
                OperationalFact::Postgres(crate::telemetry::PostgresOperationalFact::TimescaleJobRun(_)) => {
                    self.source == TIMESCALE_JOB_RUNS_SOURCE
                }
                OperationalFact::Postgres(crate::telemetry::PostgresOperationalFact::TimescaleContinuousAggregate(
                    _,
                )) => self.source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
                OperationalFact::CompilerWaiter(_) => self.source == crate::source_id::COMPILATION_GATEWAYS,
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlWorkerStarvation(_)) => {
                    self.source == crate::source_id::WORKER_QUEUE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlCurrentExecutionProfile(_)) => {
                    self.source == crate::source_id::CURRENT_EXECUTION_PROFILE
                }
                OperationalFact::ConfiguredLogRateLimits(_) => self.source == CONFIGURED_LOG_RATES_SOURCE,
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::HyperscaleLogComponent(_)) => {
                    self.source == HYPERSCALE_LOG_COMPONENTS_SOURCE
                }
                OperationalFact::DatabaseProperties(_) => self.source == DATABASE_PROPERTIES_SOURCE,
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::SuspectPages(_)) => {
                    self.source == crate::source_id::SUSPECT_PAGES
                }
                OperationalFact::Yugabyte(YugabyteOperationalFact::YsqlTermination(_)) => {
                    self.source == YB_TERMINATED_QUERIES_SOURCE
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlDatabaseFile(_)) => {
                    self.source == crate::source_id::FILE_CAPACITY
                }
                OperationalFact::Space(space) if space.population == StoragePopulation::SharedTempdbTransactionLog => {
                    self.source == crate::source_id::LOG_CAPACITY
                }
                OperationalFact::Mssql(crate::telemetry::MssqlOperationalFact::MssqlInstanceResources(_)) => {
                    self.source == INSTANCE_RESOURCES_SOURCE
                }
                OperationalFact::Retention(retainer) => retainer.source == self.source,
                OperationalFact::RetentionCoverage(_) => self.source == RetentionCoverage::SOURCE,
                OperationalFact::ExecutionGrant(grant) => grant.source == self.source,
                OperationalFact::SessionMemory(observation) => observation.source == self.source,
                OperationalFact::PageWait(observation) => observation.source == self.source,
                OperationalFact::PageTaskHolders(point) => {
                    point.page.as_ref().is_none_or(|page| page.source == self.source)
                }
                OperationalFact::PageWaitWriters(point) => {
                    point.page.as_ref().is_none_or(|page| page.source == self.source)
                }
                OperationalFact::TaskSpace(observation) => observation.source == self.source,
                OperationalFact::Postgres(crate::telemetry::PostgresOperationalFact::PostgresTransactionMetadata(
                    _,
                )) => self.source == POSTGRES_TRANSACTION_METADATA_SOURCE,
                OperationalFact::ReadableSecondaryRecovery(_) => {
                    self.source == crate::source_id::READABLE_SECONDARY_RECOVERY
                }
                OperationalFact::RuntimeDistribution(observation) => observation.distribution.source == self.source,
                _ => true,
            }
    }
}
/// A native nonzero counter row. Absence does not establish an observed zero or an unchanged reset epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct WaitCounterObservation {
    pub mechanism: Option<WaitMechanism>,
    pub source: String,
    pub wait_type: String,
    pub scope: crate::MeasurementScope,
    pub reset: crate::ResetMarker,
    pub waiting_tasks_count: String,
    pub wait_time_ms: String,
    pub signal_wait_time_ms: String,
    pub max_wait_time_ms: String,
}
impl WaitCounterObservation {
    /// Resource waiting is the checked difference of this original row's millisecond totals. A contradictory
    /// native point remains inspectable; neither input is clamped or replaced with a synthetic zero.
    pub fn resource_wait_time_ms(&self) -> Option<String> {
        if !self.is_valid() {
            return None;
        }
        self.wait_time_ms
            .parse::<u64>()
            .ok()?
            .checked_sub(self.signal_wait_time_ms.parse::<u64>().ok()?)
            .map(|value| value.to_string())
    }

    pub fn is_valid_for(&self, engine: crate::Engine) -> bool {
        self.is_valid() && self.mechanism == engine.spec().native_wait_mechanism(&self.wait_type)
    }

    pub fn is_valid(&self) -> bool {
        valid_key(&self.source)
            && valid_key(&self.wait_type)
            && [&self.waiting_tasks_count, &self.wait_time_ms, &self.signal_wait_time_ms, &self.max_wait_time_ms]
                .into_iter()
                .all(|value| valid_counter(value))
            && valid_reset(&self.reset)
    }
}

#[cfg(test)]
mod envelope_wire_tests {
    use super::*;

    #[test]
    fn nested_engine_operational_fact_keeps_exact_wire_kind_and_data_shape() {
        let fact =
            OperationalFact::Yugabyte(YugabyteOperationalFact::YsqlTermination(Box::new(YsqlTerminationObservation {
                node: "node-1".into(),
                database_oid: 16384,
                emitter_node: None,
                query_id: Some("99".into()),
                started_at: Some("2026-11-15T11:59:00Z".into()),
                ended_at: "2026-11-15T12:00:00Z".into(),
                reason: crate::TerminationReason::TempFileLimit,
                history_complete: true,
            })));
        let value = serde_json::to_value(&fact).unwrap();
        assert_eq!(value["kind"], "ysql-termination");
        assert_eq!(value["data"]["node"], "node-1");
        assert!(value.as_object().unwrap().len() == 2);
        let decoded: OperationalFact = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, fact);
    }
}
