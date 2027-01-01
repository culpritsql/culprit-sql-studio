//! The context of a page that is described before its rows.
use crate::{
    ActivitySnapshotDescription, CollectionTarget, DatasetFields, NativeReadContext, PagedSnapshotDescription,
    SourcePartition, StateSnapshotDescription, TelemetryCollection,
    activity::{ActivityFocusSource, OriginalActivity},
    request_work::FocusedRequestResult,
    source_observation::{AcquisitionPolicy, CollectionSource, SnapshotProof, SourceObservation},
};
use culprit_model::{
    DatabaseIdentity, EngineId, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
};

type Observation = SourceObservation<String, (), FocusedRequestResult<()>, (), (), NoScope>;

/// The page declares no scope, so none of these questions is asked.
struct NoScope;

impl SnapshotProof<String> for NoScope {
    fn scope_database_writable(&self) -> Option<bool> {
        unreachable!()
    }
    fn investigation_database_writable(&self, _: bool) -> Option<Option<bool>> {
        unreachable!()
    }
    fn snapshot_collection(&self, _: &StateSnapshotDescription<String>) -> TelemetryCollection<String> {
        unreachable!()
    }
    fn scope_focus_key(&self) -> Result<Option<String>> {
        unreachable!()
    }
    fn snapshot_scope_covers_request(&self, _: &StateSnapshotDescription<String>) -> bool {
        unreachable!()
    }
}

struct Page {
    target: CollectionTarget,
    partition: SourcePartition,
    observation: Observation,
    consistent: bool,
}

impl CollectionSource for Page {
    type Observation = Observation;
    fn observation(&self) -> &Observation {
        &self.observation
    }
    fn source_name(&self) -> &str {
        "inventory"
    }
    fn continuity(&self) -> &SourceContinuity {
        &SourceContinuity::Unverified
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        self.consistent
    }
}

impl ActivityFocusSource for Page {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        None
    }
    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        None
    }
}

fn page(consistent: bool, sources: &[&str]) -> Page {
    let engine = EngineId::from_static("sample");
    let snapshot = PagedSnapshotDescription {
        dataset: "inventory".into(),
        observed_from: "2020-01-01T00:00:01Z".into(),
        sources: sources.iter().map(|&source| source.into()).collect(),
    };
    Page {
        target: DatabaseIdentity::server(engine, "db", "fixture.invalid", 1433, None).into(),
        partition: SourcePartition::Target,
        observation: SourceObservation::PagedSnapshot { snapshot, header: None, scope: None },
        consistent,
    }
}

#[test]
fn a_page_described_before_its_rows_needs_a_bound_read_and_a_valid_description() {
    let described = page(true, &["inventory"]);
    let bound = NativeReadContext {
        target: described.target.clone(),
        partition: SourcePartition::Target,
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:02Z".into(),
        database_writable: Some(false),
    };
    let context = Observation::investigation_read_context(&described, Some(&bound)).unwrap();
    assert_eq!(context, NativeReadContext { observed_from: "2020-01-01T00:00:01Z".into(), ..bound.clone() });

    assert!(Observation::investigation_read_context(&described, None).is_err());
    for refused in [page(false, &["inventory"]), page(true, &[])] {
        assert!(Observation::investigation_read_context(&refused, Some(&bound)).is_err());
    }
}

/// The servers of the engine "roles" can be read-only copies. The others are nodes that all write. Only a server with a
/// role says how far its copies are. An engine's own dataset is a list of the database, or the answer to a question.
#[derive(Clone, Copy)]
enum Policy {
    List,
    Answer,
}

impl AcquisitionPolicy<()> for Policy {
    fn accepts_local_resource(_: &StateSnapshotDescription<DatasetFields<Self>>) -> bool {
        unreachable!()
    }
    fn accepts_local_read(_: DatasetFields<Self>, _: &NativeReadContext) -> bool {
        unreachable!()
    }
    fn lists_a_database(&self) -> bool {
        matches!(self, Self::List)
    }
    fn owns_database_replication(engine: &EngineId) -> bool {
        engine.as_str() == "roles"
    }
    fn servers_have_role(engine: &EngineId) -> bool {
        engine.as_str() == "roles"
    }
    fn settings_partition<'a>(_: &'a NativeReadContext, (): &()) -> Option<&'a SourcePartition> {
        None
    }
}

#[test]
fn a_list_of_tables_is_the_database_s_and_a_list_of_statements_the_server_s() {
    use DatasetFields::*;
    use SharedResourceKind::{Instance, Node};
    let of_settings = |dataset: DatasetFields<Policy>, engine: &'static str, kind, role, settings: Option<()>| {
        let engine = EngineId::from_static(engine);
        let member = SharedResourceIdentity {
            engine: engine.clone(),
            kind,
            namespace: NativeIdentity::new("servers"),
            native: NativeIdentity::new("7"),
        };
        let execution = NativeReadContext {
            target: DatabaseIdentity::server(engine, "db", "fixture.invalid", 1433, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("start".into()) },
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            database_writable: role,
        };
        let partition = dataset.acquisition_namespace(&execution.observed_from, &execution, settings.as_ref());
        partition.map(|partition| *partition == SourcePartition::Target)
    };
    let namespace = |dataset, engine, kind, role| of_settings(dataset, engine, kind, role, None);
    for (engine, kind, role) in [("roles", Instance, Some(false)), ("nodes", Node, None)] {
        for lists in [
            Tables,
            Indexes,
            Columns,
            Statistics,
            ForeignKeys,
            CheckConstraints,
            Triggers,
            Partitions,
            Sequences,
            Objects,
            Native(Policy::List),
        ] {
            assert_eq!(namespace(lists, engine, kind, role), Some(true), "{engine}");
        }
        for names_its_own_server in [Operational, Cleanup] {
            assert_eq!(namespace(names_its_own_server, engine, kind, role), Some(true), "{engine}");
        }
        for of_the_server in [StatementCounters, StatementDefinitions, RetainedPlans] {
            assert_eq!(namespace(of_the_server, engine, kind, role), Some(false), "{engine}");
        }
        assert_eq!(namespace(Settings, engine, kind, role), None, "{engine}: nobody says in which form they are");
        for has_no_pages in [
            CurrentRequestWork,
            ReadableSecondaryRecovery,
            NativeFailures,
            Jobs,
            MaintenanceProgress,
            Native(Policy::Answer),
        ] {
            assert_eq!(namespace(has_no_pages, engine, kind, role), None, "{engine}");
        }
        for has_no_settings in [Tables, Operational, StatementCounters] {
            assert_eq!(of_settings(has_no_settings, engine, kind, role, Some(())), None, "{engine}");
        }
    }
    // How far the copies of a database are belongs to the server that says so. A read-only copy knows it for itself.
    for role in [true, false] {
        assert_eq!(namespace(Replication, "roles", Instance, Some(role)), Some(false), "{role}");
    }
    assert_eq!(namespace(Replication, "roles", Instance, None), None, "nobody knows whether it's a copy");
    assert_eq!(namespace(Replication, "roles", Node, Some(true)), None, "a node isn't the server that has the copy");
    assert_eq!(namespace(Replication, "nodes", Instance, Some(true)), None, "this engine says it for no database");
    for lists in [Tables, Native(Policy::List)] {
        assert_eq!(namespace(lists, "roles", Instance, None), None, "it may have been a copy");
    }
    assert_eq!(namespace(Tables, "nodes", Instance, None), None, "no node of the cluster");
}
