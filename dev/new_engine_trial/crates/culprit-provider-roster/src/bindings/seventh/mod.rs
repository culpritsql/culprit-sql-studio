//! Project the test engine's one read into a workspace snapshot.
use crate::ProviderDeclaration;
use culprit_core::{
    LiveState, Observation, ObservationBody, Snapshot, SnapshotAcquisition, SnapshotNative,
    facts::EngineFact,
    telemetry::{RecipeAdmission, RecipeDescriptor, RecipeSelector, SnapshotDataset, TelemetryCollection},
};
use culprit_model::{Engine, Result, snapshot_options::SnapshotOptions};
use culprit_portable_roster::BuiltinPlan;
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject};
use culprit_seventh_host::SeventhHost;
use culprit_seventh_knowledge::{CACHE_FILE, ID};

pub fn declaration() -> ProviderDeclaration {
    SeventhBinding::declaration(vec![settings_read()], Vec::new(), None, None)
}

impl crate::adapter::Projection for SeventhHost {
    const SCAN_BUDGET: Self::ScanBudget = ();

    fn snapshot((base, sample): Self::Acquisition, _: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        let mut native = SnapshotNative::empty(ID);
        native.observations.push(Observation::database(CACHE_FILE, ObservationBody::Engine(EngineFact::from(sample))));
        Snapshot::from_parts(base, native).map(SnapshotAcquisition::from)
    }

    fn plan(_: Engine, plan: Self::Plan) -> Result<BuiltinPlan> {
        match plan {}
    }

    fn sessions(_: Engine, sessions: Self::Live) -> Result<LiveState> {
        match sessions {}
    }
}

type SeventhBinding = crate::adapter::Adapter<SeventhHost>;

impl crate::ProviderReads for SeventhBinding {}

impl crate::Provider for SeventhBinding {}

/// What a collector can ask for. An engine that offers nothing doesn't pass the registry's tests.
fn settings_read() -> RecipeDescriptor {
    RecipeDescriptor {
        id: "seventh.settings".into(),
        version: 1,
        late_by_seconds: 0,
        purpose: RecipePurpose::Baseline,
        selector: RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::upper_limits(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    }
}
