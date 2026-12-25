//! What Culprit collects either reaches a check, or the engine says why not.
use culprit_core::{native_spec, retained_synthesis::collected_evidence::is_shared, telemetry::*};
use culprit_model::{Engine, derived_diagnosis::EvidenceUse};
use culprit_mssql::focused_recipe;
use culprit_protocol::saved_scan::{SavedSource, ScanUse};

fn collection(selector: &RecipeSelector) -> TelemetryCollection {
    match selector {
        RecipeSelector::Collection(collection) | RecipeSelector::Source { collection, .. } => *collection,
        RecipeSelector::Focused(kind) => match kind {
            FocusedRecipeKind::Blocking => TelemetryCollection::Activity,
            FocusedRecipeKind::MaintenanceProgress => {
                TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress)
            }
            FocusedRecipeKind::CurrentRequestWork | FocusedRecipeKind::RecordedExecution => {
                TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork)
            }
            FocusedRecipeKind::Mssql(kind) => TelemetryCollection::Snapshot(SnapshotDataset::Native(
                NativeDataset::Mssql(focused_recipe::rules(*kind).dataset),
            )),
        },
    }
}

/// Every recipe of an engine, with the engine's answer for what the recipe collects.
fn answers(engine: Engine) -> Vec<(String, SavedSource<NativeDataset>, ScanUse<()>)> {
    let recipes = crate::registry::registration(engine.id()).unwrap().telemetry_recipes().to_vec();
    assert!(!recipes.is_empty(), "{} has no recipes", engine.id());
    let captures = native_spec(engine).saved_captures();
    let answer = |recipe: RecipeDescriptor| {
        let source = SavedSource::of(collection(&recipe.selector))?;
        Some((recipe.id, source, captures.use_in_scan(source)))
    };
    recipes.into_iter().filter_map(answer).collect()
}

#[test]
fn every_recipe_of_every_engine_reaches_a_check_or_says_why_not() {
    // A capture that could give findings, but that no check reads. Connect it and remove it here.
    const NOT_YET: &[&str] = &[];
    // The engine has a read of its own for these.
    const REGISTERED: &[&str] = &["clickhouse.node-health", "clickhouse.operational", "sqlite.operational"];

    let roster = culprit_portable_roster::builtin_roster();
    let (mut wrong, mut not_yet, mut registered) = (Vec::new(), Vec::new(), Vec::new());
    for engine in roster.engines() {
        for (recipe, source, answer) in answers(engine) {
            match answer {
                ScanUse::NotCollected => wrong.push(format!("{recipe} is collected, but its engine says it never is")),
                ScanUse::Shared if !is_shared(source) => wrong.push(format!("the host has no branch for {recipe}")),
                ScanUse::Registered => registered.push(recipe),
                ScanUse::EvidenceOnly(EvidenceUse::NoCheckYet) => not_yet.push(recipe),
                ScanUse::Read(()) | ScanUse::Shared | ScanUse::EvidenceOnly(_) => {}
            }
        }
    }
    not_yet.sort();
    registered.sort();
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(registered, REGISTERED);
    assert_eq!(not_yet, NOT_YET);
}
