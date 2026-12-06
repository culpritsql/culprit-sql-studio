//! Point observations retain native facts and per-source coverage, independently of displayed wording.
use super::{
    CollectionBudget, CollectionDescription, CollectionRequest, CollectionSelection, CollectionStop, CollectionSubject,
    DateTime, Deserialize, ErrorCode, NativeIdentity, NativeReadContext, Result, Serialize, SharedResourceIdentity,
    SharedResourceKind, SourceCompletion, SourceContinuity, SourceObservation, SourcePartition, StoragePopulation, TS,
    TelemetryStream, WaitMechanism, canonical_time, digest, valid_counter, valid_reset,
};
use crate::DatabaseIdentity;
use crate::telemetry::valid_key;
mod mssql;
mod postgres;
use crate::{FileKind, FileScope, SourceState};
pub use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
pub use mssql::MssqlDataset;
pub use postgres::PostgresDataset;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum SnapshotDataset {
    StatementCounters,
    StatementDefinitions,
    Sequences,
    Cleanup,
    Operational,
    Replication,
    Settings,
    CurrentRequestWork,
    ReadableSecondaryRecovery,
    NativeFailures,
    Jobs,
    Tables,
    ForeignKeys,
    Columns,
    Statistics,
    Indexes,
    CheckConstraints,
    MaintenanceProgress,
    Objects,
    Triggers,
    Partitions,
    RetainedPlans,
    Mssql(MssqlDataset),
    Mysql(MysqlDataset),
    Postgres(PostgresDataset),
}

pub use culprit_protocol::RetainedPointFamily;

pub(super) enum LocalResourceRead {
    Catalog,
    Measurement,
}

impl StateSnapshotDescription {
    pub(super) fn local_resource_read(&self) -> Option<LocalResourceRead> {
        if !self.is_valid() {
            return None;
        }
        match self.dataset {
            SnapshotDataset::Cleanup => Some(LocalResourceRead::Measurement),
            SnapshotDataset::Mssql(dataset) if dataset.is_local_resource_measurement() => {
                Some(LocalResourceRead::Measurement)
            }
            dataset if dataset.is_mssql_database_catalog() => Some(LocalResourceRead::Catalog),
            _ => None,
        }
    }
}

impl SnapshotDataset {
    pub fn retained_point_family(self) -> Option<RetainedPointFamily> {
        use RetainedPointFamily::*;
        match self {
            Self::Operational | Self::Cleanup | Self::Replication | Self::MaintenanceProgress => Some(Commit),
            Self::StatementCounters | Self::StatementDefinitions => Some(Statement),
            Self::Mssql(dataset) => dataset.is_commit_point().then_some(Commit),
            Self::Mysql(dataset) => dataset.retained_point_family(),
            Self::Postgres(dataset) => Some(dataset.retained_point_family()),
            _ => None,
        }
    }

    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::Mysql(_) => Some(crate::engines::admission_ids::MYSQL),
            Self::Postgres(_) => Some(crate::engines::admission_ids::POSTGRES),
            Self::StatementCounters
            | Self::StatementDefinitions
            | Self::Sequences
            | Self::Cleanup
            | Self::Operational
            | Self::Replication
            | Self::Settings
            | Self::CurrentRequestWork
            | Self::ReadableSecondaryRecovery
            | Self::NativeFailures
            | Self::Jobs
            | Self::Tables
            | Self::ForeignKeys
            | Self::Columns
            | Self::Statistics
            | Self::Indexes
            | Self::CheckConstraints
            | Self::MaintenanceProgress
            | Self::Objects
            | Self::Triggers
            | Self::Partitions
            | Self::RetainedPlans => None,
        }
    }

    /// Stable external name derived from the same typed identity used in saved captures.
    pub fn qualified_name(self) -> Result<String> {
        match serde_json::to_value(self).map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))? {
            serde_json::Value::String(name) => Ok(name),
            serde_json::Value::Object(owner) if owner.len() == 1 => {
                let (engine, name) = owner
                    .into_iter()
                    .next()
                    .ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
                Ok(format!(
                    "{engine}.{}",
                    name.as_str().ok_or_else(|| crate::locate_error!(CollectionStop::InvalidPage.error()))?
                ))
            }
            _ => Err(crate::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }

    pub fn stream(self) -> TelemetryStream {
        self.streams()[0]
    }
    pub fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::StatementCounters
            | Self::Sequences
            | Self::Cleanup
            | Self::Operational
            | Self::CurrentRequestWork
            | Self::ReadableSecondaryRecovery
            | Self::NativeFailures
            | Self::Jobs
            | Self::Tables
            | Self::Statistics
            | Self::Indexes
            | Self::MaintenanceProgress => &[TelemetryStream::OperationalSamples],
            Self::Replication => &[TelemetryStream::ReplicationSamples],
            Self::Settings => &[TelemetryStream::SettingObservations],
            Self::StatementDefinitions
            | Self::ForeignKeys
            | Self::Columns
            | Self::CheckConstraints
            | Self::Objects
            | Self::Triggers
            | Self::Partitions
            | Self::RetainedPlans => &[TelemetryStream::ObjectDefinitions],
            Self::Mssql(dataset) => dataset.streams(),
            Self::Mysql(dataset) => dataset.streams(),
            Self::Postgres(dataset) => dataset.streams(),
        }
    }
}

/// Declares admissible native sources before a paged read knows its final counts or observation end.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    use super::{
        CollectionBudget, CollectionDescription, CollectionRequest, CollectionSelection, CollectionStop,
        CollectionSubject, DatabaseIdentity, DateTime, Deserialize, ErrorCode, FileKind, FileScope, LocalResourceRead,
        MssqlDataset, MysqlDataset, NativeIdentity, NativeReadContext, PagedSnapshotDescription, PostgresDataset,
        Result, RetainedPointFamily, Serialize, SharedResourceIdentity, SharedResourceKind, SnapshotDataset,
        SourceCompletion, SourceContinuity, SourceObservation, SourcePartition, SourceState, SpaceAllocation,
        SpaceAllocationKind, StateSnapshotDescription, StateSourceCoverage, StoragePopulation, TS, TelemetryStream,
        WaitCounterObservation, WaitMechanism, canonical_time, digest, mssql, postgres, valid_counter, valid_reset,
    };
    use culprit_protocol as protocol;
    fn source() -> CollectionDescription {
        CollectionDescription {
            partition: crate::telemetry::SourcePartition::Target,
            target: crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "sample", "fixture.invalid", 1433, None)
                .into(),
            source: "native-paged-state".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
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
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            budget: CollectionBudget::default(),
        };
        assert!(before.matches_request(&request).is_ok());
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
        let SourceObservation::PagedSnapshot { snapshot: declared, .. } = &mut original.observation else { panic!() };
        declared.dataset = SnapshotDataset::Tables;
        original.partition = SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::engine_ids::MSSQL,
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
                .completed(SourceCompletion::local_resource(snapshot.clone(), Box::new(execution.clone())))
                .unwrap()
                .unwrap();
            assert_eq!(completed.observation.local_resource_writable().map(|(_, w)| w), Some(writable));
            assert_eq!(completed.snapshot_read_context().unwrap(), execution);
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
                    execution.target = crate::DatabaseIdentity::server(
                        crate::engine_ids::MSSQL,
                        "other-db",
                        "fixture.invalid",
                        1433,
                        None,
                    )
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
                original.completed(SourceCompletion::local_resource(snapshot, Box::new(execution))).is_err(),
                "{case}"
            );
        }
    }
    #[test]
    fn completion_adds_final_counts_and_times_without_changing_source_identity_or_scope() {
        let before = source();
        let completed = before.completed(SourceCompletion::plain_snapshot(completion())).unwrap().unwrap();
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
            assert!(before.completed(SourceCompletion::plain_snapshot(wrong)).is_err(), "{field}");
        }
    }
}
pub use culprit_model::coverage::StateSourceCoverage;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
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
    use super::{
        CollectionBudget, CollectionDescription, CollectionRequest, CollectionSelection, CollectionStop,
        CollectionSubject, DatabaseIdentity, DateTime, Deserialize, ErrorCode, FileKind, FileScope, LocalResourceRead,
        MssqlDataset, MysqlDataset, NativeIdentity, NativeReadContext, PagedSnapshotDescription, PostgresDataset,
        Result, RetainedPointFamily, Serialize, SharedResourceIdentity, SharedResourceKind, SnapshotDataset,
        SourceCompletion, SourceContinuity, SourceObservation, SourcePartition, SourceState, SpaceAllocation,
        SpaceAllocationKind, StateSnapshotDescription, StateSourceCoverage, StoragePopulation, TS, TelemetryStream,
        WaitCounterObservation, WaitMechanism, canonical_time, digest, mssql, postgres, valid_counter, valid_reset,
    };
    use culprit_protocol as protocol;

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
#[derive(crate::EngineOwners)]
pub enum SpaceAllocationKind {
    UserObjects,
    InternalObjects,
    VersionStore,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SpaceAllocation {
    pub kind: SpaceAllocationKind,
    pub bytes: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
/// A native nonzero counter row. Absence does not establish an observed zero or an unchanged reset epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

    pub fn is_valid_for(&self, engine: crate::EngineId) -> bool {
        self.is_valid()
            && self.mechanism == crate::engines::native_spec_for_id(&engine).native_wait_mechanism(&self.wait_type)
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

impl SnapshotDataset {
    pub(in crate::telemetry) fn permits_plain_capture(self) -> bool {
        match self {
            Self::Jobs | Self::MaintenanceProgress | Self::CurrentRequestWork => false,
            Self::Mssql(dataset) => dataset.permits_plain_capture(),
            _ => true,
        }
    }
}
