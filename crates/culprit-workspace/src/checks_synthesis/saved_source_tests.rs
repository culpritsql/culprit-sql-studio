//! What Culprit collects either reaches a check, or the engine says why not.
use culprit_core::{
    retained_synthesis::collected_evidence::{captures_of, is_shared},
    telemetry::*,
};
use culprit_model::{
    Engine, StateSourceCoverage,
    derived_diagnosis::{DerivedOutputCoverage, EvidenceUse},
};
use culprit_mssql::focused_recipe;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::saved_scan::{SavedSource, ScanUse};

use super::operational_tests::{RECORDED_AT, display, mssql_database_base, policy, seal_operational};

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
    let captures = captures_of(&engine.id());
    let answer = |recipe: RecipeDescriptor| {
        let source = SavedSource::of(collection(&recipe.selector))?;
        Some((recipe.id, source, captures.use_in_scan(source)))
    };
    recipes.into_iter().filter_map(answer).collect()
}

#[test]
fn every_recipe_of_every_engine_reaches_a_check_or_says_why_not() {
    // These captures could give findings, but the checks beside them don't read them yet. Connect one and remove it
    // here in the same change. No name can be added: a new capture comes with its check.
    const AWAITS_CHECK: &[(&str, &[&str])] = &[
        ("mariadb.galera", &["cluster-health"]),
        ("mariadb.thread-pool", &["row-lock-waits"]),
        ("mssql.cached-runtime", &[]),
        ("mssql.index-operations", &["heap-table", "hot-rows", "last-page-insert", "lock-escalations"]),
        ("mssql.managed-instance-resource-history", &["tier-limit"]),
        ("mssql.missing-indexes", &["missing-index"]),
        ("mssql.pool-resource-history", &["tier-limit"]),
        ("mssql.query-compilation", &["compilation-policy", "compile-queue"]),
        ("mssql.replication", &["replica-lag"]),
        ("mssql.resource-history", &["tier-limit"]),
        ("mssql.statement-grants", &["memory-grant"]),
        ("mssql.tuning", &["tuning-advice"]),
        ("mysql.cleanup", &["held-cleanup"]),
        ("mysql.group-replication", &["cluster-health"]),
        ("mysql.operational", &["row-lock-waits"]),
        ("mysql.replication", &["replica-lag"]),
        ("postgres.cleanup", &["held-cleanup"]),
        ("postgres.instance-operational", &["connection-churn", "multixact-age"]),
        ("postgres.operational", &["connection-churn", "multixact-age"]),
        ("postgres.replication", &["replica-lag"]),
        ("yugabyte.operational", &[]),
    ];
    // The engine has a read of its own for these.
    const REGISTERED: &[&str] = &["clickhouse.node-health", "clickhouse.operational", "sqlite.operational"];

    let roster = culprit_portable_roster::builtin_roster();
    let (mut wrong, mut awaits, mut registered) = (Vec::new(), Vec::new(), Vec::new());
    for engine in roster.engines() {
        for (recipe, source, answer) in answers(engine) {
            match answer {
                ScanUse::NotCollected => wrong.push(format!("{recipe} is collected, but its engine says it never is")),
                ScanUse::Shared if !is_shared(source) => wrong.push(format!("the host has no branch for {recipe}")),
                ScanUse::Registered => registered.push(recipe),
                ScanUse::AwaitsCheck(checks) => awaits.push((recipe, checks)),
                ScanUse::Read(()) | ScanUse::Shared | ScanUse::EvidenceOnly(_) => {}
            }
        }
    }
    awaits.sort();
    registered.sort();
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(registered, REGISTERED);
    let awaits: Vec<(&str, Vec<&str>)> =
        awaits.iter().map(|(recipe, checks)| (&**recipe, checks.iter().map(|check| &**check).collect())).collect();
    let expected: Vec<_> = AWAITS_CHECK.iter().map(|(recipe, checks)| (*recipe, checks.to_vec())).collect();
    assert_eq!(awaits, expected);
}

type Capture = (CollectionDescription, Vec<TelemetryRecord>);

/// The state of the findings after the whole way of a capture, and the checks that found something.
async fn published((source, records): Capture) -> (DerivedOutputCoverage, Vec<String>) {
    let capture = seal_operational(source, records).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let checks = output.findings.iter().map(|row| row.finding.check.to_string()).collect();
    (output.description.output_coverage.findings, checks)
}

#[tokio::test]
async fn a_capture_that_no_check_reads_publishes_the_reason_or_the_awaited_checks() {
    let capture = |dataset| {
        let sources = vec![StateSourceCoverage::collected("fixture-source".into(), 0)];
        (mssql_database_base(dataset, sources, 0), vec![])
    };
    let native = |dataset| SnapshotDataset::Native(NativeDataset::Mssql(dataset));

    let (replication, found) = published(capture(SnapshotDataset::Replication)).await;
    let DerivedOutputCoverage::AwaitsCheck { checks } = replication else { panic!("{replication:?}") };
    assert_eq!(checks, ["replica-lag"]);
    assert!(found.is_empty());

    let (memory, found) = published(capture(native(MssqlDataset::MemoryFailures))).await;
    assert_eq!(memory, DerivedOutputCoverage::EvidenceOnly { used_for: EvidenceUse::Incidents });
    assert!(found.is_empty());
}
