//! A snapshot selects at most one source, participant or native target.
//! An explicit partition is only meaningful for a focused lookup.
use crate::{
    DatasetFields, DiagnosticCaptureRef, SourcePartition, TelemetryCollection,
    activity::{ActivityRequestFocus, ActivityWaitFocus, AskedChain, SnapshotSelectionFocus},
    own_rows::Lends,
    source_read::{ReadQuestion, SelectedRead},
};
use culprit_model::CaptureIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SnapshotInput<Row, Target> {
    Source(String),
    Focused {
        focus: SnapshotSelectionFocus<Row>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        partition: Option<Box<SourcePartition>>,
    },
    Target(Box<Target>),
    /// Go on with a catalog behind the last row of an earlier capture, as [`culprit_model::coverage::CatalogPart`]
    /// names it.
    After(Vec<i32>),
}

/// What a request selected, lent to the engine that judges the answer.
#[derive(Clone, Copy, Debug)]
pub enum Selected<'a, Row, Own> {
    /// The plain read of the dataset.
    Everything,
    Source(&'a str),
    Focused {
        focus: &'a SnapshotSelectionFocus<Row>,
        partition: Option<&'a SourcePartition>,
    },
    Target(&'a Own),
    /// The rest of a catalog, behind this row.
    After(&'a [i32]),
}

impl<'a, Row, Target> Selected<'a, Row, Target> {
    pub fn by(input: Option<&'a SnapshotInput<Row, Target>>) -> Self {
        match input {
            None => Self::Everything,
            Some(SnapshotInput::Source(source)) => Self::Source(source),
            Some(SnapshotInput::Focused { focus, partition }) => {
                Self::Focused { focus, partition: partition.as_deref() }
            }
            Some(SnapshotInput::Target(target)) => Self::Target(target),
            Some(SnapshotInput::After(row)) => Self::After(row),
        }
    }

    /// The same selection in the terms of one engine. `None` if its target is another engine's, which no answer of this
    /// one can fit.
    pub fn lend<Own>(self) -> Option<Selected<'a, Row, Own>>
    where
        Target: Lends<Own>,
    {
        Some(match self {
            Self::Everything => Selected::Everything,
            Self::Source(source) => Selected::Source(source),
            Self::Focused { focus, partition } => Selected::Focused { focus, partition },
            Self::Target(target) => Selected::Target(target.lend()?),
            Self::After(row) => Selected::After(row),
        })
    }
}

/// The recipe that reads what the server itself recorded about one execution. Any engine with such a record uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedExecutionRecipe;

/// What a request selects beyond a whole dataset. The engine that owns the target answers, for the datasets of its host.
pub trait SelectionTarget<D, Row> {
    /// The recipes that read such targets.
    type Recipe;
    /// The recipe that reads the target from this dataset. Without one, the request isn't read.
    fn selection_recipe_kind(&self, dataset: DatasetFields<D>) -> Option<Self::Recipe>;
    fn is_valid_snapshot_selection(&self, subject: &crate::CollectionSubject, dataset: DatasetFields<D>) -> bool;
    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus<Row>>;
    fn selection_requires_authenticated_parent(&self) -> bool;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CollectionSelection<D, Row, Target, Focus, Execution> {
    QueryHistory {
        from: String,
        until: String,
    },
    ResourceHistory {
        from: String,
        until: String,
    },
    DeadlockHistory {
        from: String,
        until: String,
        /// Where the read before this one said that it goes on.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        after: Option<String>,
    },
    Activity {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        focus: Option<Box<ActivityRequestFocus<Row>>>,
        /// The others of a chain, whose statements the read also brings.
        #[serde(default, skip_serializing_if = "AskedChain::is_empty")]
        #[ts(as = "Option<AskedChain>", optional)]
        chain: AskedChain,
    },
    Snapshot {
        dataset: DatasetFields<D>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        input: Option<SnapshotInput<Row, Target>>,
    },
    SourceRead {
        focus: Box<Focus>,
        execution: Box<Execution>,
    },
    CollectorConnection {
        attempt: CaptureIdentity,
    },
    Diagnostics {
        parent: DiagnosticCaptureRef,
        controller_version: u32,
        step_id: String,
    },
    DerivedDiagnosis {
        analysis_id: String,
    },
}

impl<D, Row, Target, Focus, Execution> CollectionSelection<D, Row, Target, Focus, Execution> {
    pub const fn plain_activity() -> Self {
        Self::Activity { focus: None, chain: AskedChain::none() }
    }

    pub fn focused_blocking(focus: impl Into<Box<ActivityRequestFocus<Row>>>) -> Self {
        Self::blocking_chain(focus, AskedChain::default())
    }

    pub fn blocking_chain(focus: impl Into<Box<ActivityRequestFocus<Row>>>, chain: AskedChain) -> Self {
        Self::Activity { focus: Some(focus.into()), chain }
    }

    pub const fn plain_snapshot(dataset: DatasetFields<D>) -> Self {
        Self::Snapshot { dataset, input: None }
    }

    /// Go on with a catalog behind the last row of an earlier capture.
    pub const fn continued_snapshot(dataset: DatasetFields<D>, after: Vec<i32>) -> Self {
        Self::Snapshot { dataset, input: Some(SnapshotInput::After(after)) }
    }

    pub fn source_snapshot(dataset: DatasetFields<D>, source: impl Into<String>) -> Self {
        Self::Snapshot { dataset, input: Some(SnapshotInput::Source(source.into())) }
    }

    pub fn target_snapshot(dataset: DatasetFields<D>, target: impl Into<Target>) -> Self {
        Self::Snapshot { dataset, input: Some(SnapshotInput::Target(Box::new(target.into()))) }
    }

    fn focused_snapshot(
        dataset: DatasetFields<D>,
        focus: SnapshotSelectionFocus<Row>,
        partition: Option<SourcePartition>,
    ) -> Self {
        Self::Snapshot { dataset, input: Some(SnapshotInput::Focused { focus, partition: partition.map(Box::new) }) }
    }

    pub fn focused_request_snapshot(
        dataset: DatasetFields<D>,
        focus: impl Into<Box<ActivityRequestFocus<Row>>>,
    ) -> Self {
        Self::focused_snapshot(dataset, SnapshotSelectionFocus::Request(focus.into()), None)
    }

    /// A focused database read cannot borrow the participant of another dataset, wait or shared partition.
    pub fn database_request_focus(&self, dataset: DatasetFields<D>) -> Option<&ActivityRequestFocus<Row>>
    where
        D: PartialEq,
    {
        match self {
            Self::Snapshot {
                dataset: selected,
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
            } if *selected == dataset => Some(focus),
            _ => None,
        }
    }

    pub fn shared_request_snapshot(
        dataset: DatasetFields<D>,
        focus: impl Into<Box<ActivityRequestFocus<Row>>>,
        partition: SourcePartition,
    ) -> Self {
        Self::focused_snapshot(dataset, SnapshotSelectionFocus::Request(focus.into()), Some(partition))
    }

    pub fn focused_wait_snapshot(dataset: DatasetFields<D>, focus: impl Into<Box<ActivityWaitFocus<Row>>>) -> Self {
        Self::focused_snapshot(dataset, SnapshotSelectionFocus::Wait { focus: focus.into(), waiters: None }, None)
    }

    pub fn shared_wait_snapshot(
        dataset: DatasetFields<D>,
        focus: impl Into<Box<ActivityWaitFocus<Row>>>,
        partition: SourcePartition,
    ) -> Self {
        let focus = SnapshotSelectionFocus::Wait { focus: focus.into(), waiters: None };
        Self::focused_snapshot(dataset, focus, Some(partition))
    }

    pub fn shared_partition(&self) -> Option<&SourcePartition> {
        match self {
            Self::Snapshot { input: Some(SnapshotInput::Focused { partition, .. }), .. } => partition.as_deref(),
            _ => None,
        }
    }

    /// The last row of the capture that this one goes on from.
    pub fn catalog_position(&self) -> Option<&Vec<i32>> {
        match self {
            Self::Snapshot { input: Some(SnapshotInput::After(after)), .. } => Some(after),
            _ => None,
        }
    }

    pub fn snapshot_target(&self) -> Option<&Target> {
        match self {
            Self::Snapshot { input: Some(SnapshotInput::Target(target)), .. } => Some(target),
            _ => None,
        }
    }
    pub fn collection(&self) -> TelemetryCollection<DatasetFields<D>>
    where
        D: Copy,
        Focus: SelectedRead<Dataset = D>,
    {
        match self {
            Self::SourceRead { focus, .. } => focus.question().contract().collection(),
            Self::QueryHistory { .. } => TelemetryCollection::QueryHistory,
            Self::ResourceHistory { .. } => TelemetryCollection::ResourceHistory,
            Self::DeadlockHistory { .. } => TelemetryCollection::DeadlockHistory,
            Self::Activity { .. } => TelemetryCollection::Activity,
            Self::DerivedDiagnosis { .. } => TelemetryCollection::DerivedDiagnosis,
            Self::CollectorConnection { .. } => TelemetryCollection::CollectorConnections,
            Self::Diagnostics { .. } => TelemetryCollection::Diagnostics,
            Self::Snapshot { dataset, .. } => TelemetryCollection::Snapshot(*dataset),
        }
    }

    pub fn focus(&self) -> Option<&ActivityRequestFocus<Row>>
    where
        Target: SelectionTarget<D, Row>,
    {
        match self {
            Self::Activity { focus, .. } => focus.as_deref(),
            Self::Snapshot { input: Some(SnapshotInput::Focused { focus, .. }), .. } => Some(focus.participant()),
            _ => self.snapshot_target().and_then(SelectionTarget::<D, Row>::selection_activity_focus),
        }
    }

    /// Retained parents have to be authenticated before this work can begin or resume.
    pub fn requires_authenticated_parent(&self) -> bool
    where
        Target: SelectionTarget<D, Row>,
    {
        self.focus().is_some()
            || matches!(self, Self::SourceRead { .. } | Self::Diagnostics { .. })
            || self.snapshot_target().is_some_and(SelectionTarget::<D, Row>::selection_requires_authenticated_parent)
    }
}

mod admission;
pub use admission::SnapshotAdmission;

#[cfg(test)]
mod tests {
    use super::{CollectionSelection, SelectionTarget, SnapshotInput};
    use crate::{CollectionSubject, DatasetFields, activity::ActivityRequestFocus};
    use serde_json::{from_value, json, to_value};
    type Selection = CollectionSelection<(), (), String, (), ()>;

    #[test]
    fn only_a_focused_snapshot_can_name_a_partition_and_a_target_cannot_also_name_a_source() {
        let dataset = DatasetFields::Tables;
        let plain = Selection::plain_snapshot(dataset);
        let source = Selection::source_snapshot(dataset, "selected");
        let target = Selection::target_snapshot(dataset, "target");
        let continued = Selection::continued_snapshot(dataset, vec![-7, 2]);
        let wire = to_value(&plain).unwrap();
        assert_eq!(wire, json!({"kind":"snapshot","dataset":to_value(dataset).unwrap()}));
        for selection in [plain, source, target, continued] {
            let value = to_value(&selection).unwrap();
            assert_eq!(from_value::<Selection>(value.clone()).unwrap(), selection);
            for field in ["source", "target", "focus", "partition"] {
                let mut extra = value.clone();
                extra[field] = json!("conflicting");
                assert!(from_value::<Selection>(extra).is_err(), "{field}");
            }
        }
        let mut conflict = to_value(Selection::target_snapshot(dataset, "one")).unwrap();
        conflict["input"]["source"] = json!("second");
        assert!(from_value::<Selection>(conflict).is_err());
        let target = SnapshotInput::<(), String>::Target(Box::new("one".into()));
        let mut extra = to_value(target).unwrap();
        extra["partition"] = json!({"kind":"target"});
        assert!(from_value::<SnapshotInput<(), String>>(extra).is_err());
    }

    /// An engine's target that either goes back to a saved capture or doesn't.
    struct Target(bool);
    impl SelectionTarget<(), ()> for Target {
        type Recipe = ();
        fn selection_recipe_kind(&self, _: DatasetFields<()>) -> Option<()> {
            Some(())
        }
        fn is_valid_snapshot_selection(&self, _: &CollectionSubject, _: DatasetFields<()>) -> bool {
            true
        }
        fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus<()>> {
            None
        }
        fn selection_requires_authenticated_parent(&self) -> bool {
            self.0
        }
    }

    #[test]
    fn the_engine_says_whether_its_target_goes_back_to_a_saved_capture() {
        type Selection = CollectionSelection<(), (), Target, (), ()>;
        let needs = |selection: Selection| selection.requires_authenticated_parent();
        assert!(needs(Selection::target_snapshot(DatasetFields::Tables, Target(true))));
        assert!(!needs(Selection::target_snapshot(DatasetFields::Tables, Target(false))));
        assert!(!needs(Selection::plain_snapshot(DatasetFields::Tables)));
        assert!(needs(Selection::SourceRead { focus: Box::new(()), execution: Box::new(()) }));
    }
}
