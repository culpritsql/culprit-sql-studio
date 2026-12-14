//! Point observations retain native facts and per-source coverage, independently of displayed wording.

use culprit_postgres_knowledge::source_question::DatasetRules as PostgresDatasetRules;

use super::{CollectionDescription, Deserialize, Result, Serialize, SourceObservation, TS};
#[cfg(test)]
use culprit_model::{coverage::SourceState, error::ErrorCode};
pub(super) use culprit_mssql::dataset::LocalResourceRead;
use culprit_mssql::dataset::{DatasetRules, UnscopedRead};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_protocol::TelemetryStream;
#[cfg(test)]
use {
    super::{CollectionRequest, CollectionSelection, SourceCompletion},
    culprit_model::{
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        plan::digest,
        time::SourceContinuity,
    },
    culprit_protocol::{CollectionBudget, NativeReadContext, SourcePartition},
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum NativeDataset {
    Mssql(MssqlDataset),
    Mysql(MysqlDataset),
    Postgres(PostgresDataset),
}

use culprit_protocol::RetainedPointFamily;
pub type SnapshotDataset = culprit_protocol::DatasetFields<NativeDataset>;

pub(super) fn local_resource_read(snapshot: &StateSnapshotDescription) -> Option<LocalResourceRead> {
    if !snapshot.is_valid() {
        return None;
    }
    LocalResourceRead::for_dataset(snapshot.dataset.try_map_native(NativeDataset::mssql)?)
}

pub(crate) fn mssql_local_resource_accepts_partition(
    snapshot: &StateSnapshotDescription,
    target: &culprit_protocol::CollectionTarget,
    partition: &culprit_protocol::SourcePartition,
) -> bool {
    local_resource_read(snapshot).is_some_and(|read| read.accepts_partition(target, partition))
}

impl From<MysqlDataset> for NativeDataset {
    fn from(dataset: MysqlDataset) -> Self {
        Self::Mysql(dataset)
    }
}

impl From<MssqlDataset> for NativeDataset {
    fn from(dataset: MssqlDataset) -> Self {
        Self::Mssql(dataset)
    }
}

impl NativeDataset {
    pub fn mssql(self) -> Option<MssqlDataset> {
        match self {
            Self::Mssql(dataset) => Some(dataset),
            _ => None,
        }
    }

    pub(super) fn partition_verdict(self, source: &CollectionDescription) -> Option<bool> {
        match self {
            Self::Mssql(dataset) => {
                let plain = matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. });
                match dataset.unscoped_read(&source.target, plain) {
                    UnscopedRead::Refused => Some(false),
                    UnscopedRead::Processor(read) => Some(source.matches_processor_read(read)),
                    UnscopedRead::ChangeCapture(_)
                    | UnscopedRead::RequestMeasurement
                    | UnscopedRead::NativeMeasurement
                    | UnscopedRead::PlanCacheSummary
                    | UnscopedRead::Standard => None,
                }
            }
            Self::Mysql(dataset) => dataset.partition_verdict(),
            Self::Postgres(_) => None,
        }
    }

    pub(super) fn unscoped_row_verdict(self, row: &crate::Observation, source: &CollectionDescription) -> Option<bool> {
        use culprit_mssql::{facts::snapshot::SnapshotSample, operations::change_capture::ChangeCaptureSample};

        let Self::Mssql(dataset) = self else { return None };
        let accepted = match dataset.unscoped_read(&source.target, true) {
            UnscopedRead::Refused => false,
            UnscopedRead::Processor(read) => source.accepts_processor_row(read, row),
            UnscopedRead::ChangeCapture(family) => row
                .change_capture_point()
                .is_some_and(|point| point.family() == family && source.accepts_change_capture_point(point)),
            UnscopedRead::RequestMeasurement => row.native_fact().is_some_and(|point| {
                source.source_read_context().is_ok_and(|context| point.matches_request_measurement(dataset, &context))
            }),
            UnscopedRead::NativeMeasurement => row
                .native_fact()
                .is_some_and(|point| point.matches_native_measurement(dataset, &source.target, &row.sample_identity())),
            UnscopedRead::PlanCacheSummary => {
                source.target.database().is_some()
                    && culprit_mssql::plan_cache::summary::PlanCacheSummary::accepts_row(row)
            }
            UnscopedRead::Standard => return None,
        };
        Some(accepted)
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(match self {
            Self::Mssql(_) => crate::engines::admission_ids::MSSQL,
            Self::Mysql(_) => crate::engines::admission_ids::MYSQL,
            Self::Postgres(_) => crate::engines::admission_ids::POSTGRES,
        })
    }
}

impl culprit_protocol::NativeDatasetRules for NativeDataset {
    fn validate_plain_subject(self, subject: &culprit_protocol::CollectionSubject) -> Result<()> {
        match self {
            Self::Mssql(dataset) => dataset.validate_plain_subject(subject),
            Self::Mysql(dataset) => dataset.validate_plain_subject(subject),
            Self::Postgres(_) => Ok(()),
        }
    }

    fn retained_point_family(self) -> Option<RetainedPointFamily> {
        match self {
            Self::Mssql(dataset) => dataset.is_commit_point().then_some(RetainedPointFamily::Commit),
            Self::Mysql(dataset) => dataset.retained_point_family(),
            Self::Postgres(dataset) => Some(dataset.retained_point_family()),
        }
    }

    fn permits_plain_capture(self) -> bool {
        match self {
            Self::Mssql(dataset) => dataset.permits_plain_capture(),
            Self::Mysql(_) | Self::Postgres(_) => true,
        }
    }

    fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::Mssql(dataset) => dataset.streams(),
            Self::Mysql(dataset) => dataset.streams(),
            Self::Postgres(dataset) => dataset.streams(),
        }
    }
}

pub type PagedSnapshotDescription = culprit_protocol::PagedSnapshotDescription<SnapshotDataset>;
pub type StateSnapshotDescription = culprit_protocol::StateSnapshotDescription<SnapshotDataset>;

#[cfg(test)]
mod dataset_tests {
    use super::{MssqlDataset, NativeDataset, SnapshotDataset};

    #[test]
    fn narrowing_a_dataset_keeps_shared_and_own_native_selections_only() {
        let own = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters));
        let other = SnapshotDataset::Native(NativeDataset::Mysql(super::MysqlDataset::RuntimeDistributions));
        assert_eq!(
            own.try_map_native(NativeDataset::mssql),
            Some(culprit_protocol::DatasetFields::Native(MssqlDataset::WaitCounters))
        );
        assert_eq!(
            SnapshotDataset::Jobs.try_map_native(NativeDataset::mssql),
            Some(culprit_protocol::DatasetFields::Jobs)
        );
        assert_eq!(other.try_map_native(NativeDataset::mssql), None);
    }

    #[test]
    fn stored_dataset_names_remain_distinct_from_declared_read_namespaces() {
        for (dataset, wire, name) in [
            (SnapshotDataset::Jobs, r#""jobs""#, "jobs"),
            (
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
                r#"{"mssql":"wait-counters"}"#,
                "mssql.wait-counters",
            ),
        ] {
            assert_eq!(serde_json::to_string(&dataset).unwrap(), wire);
            assert_eq!(serde_json::from_str::<SnapshotDataset>(wire).unwrap(), dataset);
            assert_eq!(dataset.qualified_name().unwrap(), name);
        }
        for wrong in [r#"{"native":"jobs"}"#, r#"{"mssql":"jobs"}"#, r#""wait-counters""#] {
            assert!(serde_json::from_str::<SnapshotDataset>(wrong).is_err(), "{wrong}");
        }
    }
}

#[cfg(test)]
mod paging_tests {
    use super::{
        CollectionBudget, CollectionDescription, CollectionRequest, CollectionSelection, NativeIdentity,
        NativeReadContext, PagedSnapshotDescription, SharedResourceIdentity, SharedResourceKind, SnapshotDataset,
        SourceCompletion, SourceContinuity, SourceObservation, SourcePartition, StateSnapshotDescription,
        TelemetryStream, digest,
    };
    use culprit_model::coverage::StateSourceCoverage;

    fn source() -> CollectionDescription {
        CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "sample",
                "fixture.invalid",
                1433,
                None,
            )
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
            subject: culprit_protocol::CollectionSubject::Database,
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
                engine: culprit_portable_roster::engine_ids::MSSQL,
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
                    execution.target = culprit_model::identity::DatabaseIdentity::server(
                        culprit_portable_roster::engine_ids::MSSQL,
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
    fn only_a_completed_matching_snapshot_can_bind_a_declared_read() {
        let before = source();
        let bind = |_: Option<&crate::facts::EngineFact>| Ok((culprit_model::SourceId::from_static("read-source"), ()));
        assert!(before.declared_snapshot(SnapshotDataset::Operational, bind).is_err());
        let completed = before.completed(SourceCompletion::plain_snapshot(completion())).unwrap().unwrap();
        assert!(completed.declared_snapshot(SnapshotDataset::Tables, bind).is_err());
        let read = completed.declared_snapshot(SnapshotDataset::Operational, bind).unwrap();
        assert_eq!(read.target, before.target);
        assert_eq!(read.partition, before.partition);
        assert_eq!(read.source.as_str(), "read-source");
        assert_eq!(read.observation, completion().observation_frame().unwrap());
        assert_eq!(read.continuity, before.continuity);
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

#[cfg(test)]
mod coverage_tests {
    use super::{ErrorCode, SnapshotDataset, SourceState, StateSnapshotDescription};
    use culprit_model::coverage::StateSourceCoverage;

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
