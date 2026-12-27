//! The new engine trial's adapter. It reads the saved SQLite demo under its own name.

use culprit_core::facts::EngineFact;
use culprit_core::telemetry::{
    RecipeAdmission, RecipeDescriptor, RecipeSelector, SnapshotDataset, TelemetryCollection,
};
use culprit_core::{LiveState, Observation, ObservationBody, SnapshotAcquisition, SnapshotDraft};
use culprit_model::{
    Ability, Engine, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::{CollectionBudget, RecipePurpose, SourceShutdown, recipes::RecipeSubject};
use culprit_provider_contract::{Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReads};
use culprit_seventh_provider::{CACHE_FILE, DECLARED_READS, ID, read_cache_file};

struct Seventh(Engine);

pub fn declaration() -> ProviderDeclaration {
    ProviderDeclaration {
        engine: ID,
        reads: DECLARED_READS,
        construction: ProviderConstructionPolicy::DeferredNativeWork,
        open: |spec, owner, context| {
            // A tunnel that somebody asked for is never skipped.
            if spec.ssh.is_some() || spec.transport.is_some() {
                return Err(culprit_model::EngineRefusal::InvalidSource.into());
            }
            context.complete_reader_coverage();
            Ok(Box::new(Seventh(owner)))
        },
        recipes: vec![settings_read()],
        builtin_safety: None,
        profile_selectors: Vec::new(),
        cost_qualification: None,
    }
}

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

fn saved() -> SnapshotDraft {
    let demo = include_str!("../../../../../fixtures/sqlite-demo.json").replace(r#""sqlite""#, r#""seventh""#);
    let mut demo: serde_json::Value = serde_json::from_str(&demo).unwrap();
    for query in demo["workload"]["queries"].as_array_mut().unwrap() {
        query["plan"].take(); // This engine has no plan format, so a plan of its own can't be read.
    }
    let mut scan: SnapshotDraft = serde_json::from_value(demo).unwrap();
    let fact = EngineFact::from(read_cache_file());
    scan.observations.push(Observation::database(CACHE_FILE, ObservationBody::Engine(fact)));
    scan
}

#[async_trait::async_trait]
impl ProviderReads for Seventh {
    fn engine(&self) -> Engine {
        self.0
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(saved().server)
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        SnapshotAcquisition::from_snapshot(saved())
    }
}

#[async_trait::async_trait]
impl Provider for Seventh {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(self.0.refused(Ability::PlanEstimates))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(self.0.refused(Ability::Sessions))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(self.0.refused(Ability::Writes))
    }
}
