//! The context of a page that is described before its rows.
use crate::{
    ActivitySnapshotDescription, CollectionSubject, CollectionTarget, NativeReadContext, PagedSnapshotDescription,
    SourcePartition, StateSnapshotDescription, TelemetryCollection,
    activity::{ActivityFocusSource, OriginalActivity},
    collection_selection::SnapshotInput,
    request_work::FocusedRequestResult,
    source_observation::{CollectionSource, SnapshotProof, SourceObservation},
};
use culprit_model::{DatabaseIdentity, EngineId, Result, SourceContinuity};

type Observation = SourceObservation<String, (), (), FocusedRequestResult<()>, (), (), NoScope>;

/// The page declares no scope, so none of these questions is asked.
struct NoScope;

impl SnapshotProof<String> for NoScope {
    type Source = Page;
    type Row = ();
    fn scope_database_writable(&self) -> Option<bool> {
        unreachable!()
    }
    fn investigation_database_writable(&self, _: bool) -> Option<Option<bool>> {
        unreachable!()
    }
    fn matches_selection_scope(
        &self,
        _: &Page,
        _: &StateSnapshotDescription<String>,
        _: &CollectionSubject,
        _: Option<&SnapshotInput<(), Self>>,
    ) -> bool {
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
