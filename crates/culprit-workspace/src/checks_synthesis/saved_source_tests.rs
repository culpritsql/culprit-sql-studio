//! What Culprit collects either reaches a check, or the engine says why not.
use culprit_core::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    retained_synthesis::collected_evidence::{captures_of, is_shared},
    telemetry::*,
};
use culprit_model::{
    Counter, DatabaseIdentity, Engine, MeasurementScope, NativeIdentity, StateSourceCoverage,
    check_evidence::CheckStatus,
    derived_diagnosis::{DerivedOutputCoverage, EvidenceUse},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::SequenceCapacity,
    t,
};
use culprit_mssql::focused_recipe;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    recipes::RecipeSubject,
    saved_scan::{SavedSource, ScanUse},
};

use super::operational_tests::{RECORDED_AT, display, mssql_database_base, policy, seal_between, seal_operational};
use crate::capture_fixtures::{
    cleanup::{CleanupCase, cleanup_evidence},
    replication::{ReplicationCase, read_at, replication_evidence},
};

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
fn answers(engine: Engine) -> Vec<(RecipeDescriptor, SavedSource<NativeDataset>, ScanUse<()>)> {
    let recipes = crate::registry::registration(engine.id()).unwrap().telemetry_recipes().to_vec();
    assert!(!recipes.is_empty(), "{} has no recipes", engine.id());
    let captures = captures_of(&engine.id());
    let answer = |recipe: RecipeDescriptor| {
        let source = SavedSource::of(collection(&recipe.selector))?;
        Some((recipe, source, captures.use_in_scan(source)))
    };
    recipes.into_iter().filter_map(answer).collect()
}

#[test]
fn every_recipe_of_every_engine_reaches_a_check_or_says_why_not() {
    // These captures could give findings, but the checks beside them don't read them yet. Connect one and remove it
    // here in the same change. No name can be added: a new capture comes with its check.
    const AWAITS_CHECK: &[(&str, &[&str])] = &[
        ("mariadb.galera", &["cluster-health"]),
        ("mssql.cached-runtime", &[]),
        ("mssql.managed-instance-resource-history", &["tier-limit"]),
        ("mssql.pool-resource-history", &["tier-limit"]),
        ("mssql.query-compilation", &["compilation-policy"]),
        ("mssql.resource-history", &["tier-limit"]),
        ("mssql.statement-grants", &["memory-grant"]),
        ("mysql.group-replication", &["cluster-health"]),
        ("yugabyte.operational", &[]),
    ];
    // The engine has a read of its own for these.
    const REGISTERED: &[&str] = &["clickhouse.node-health", "clickhouse.operational", "sqlite.operational"];

    // These describe a whole server or pool, and a scan is about one database. The capture publishes that as the reason.
    const WHOLE_SERVER: &[&str] = &[
        "mariadb.thread-pool",
        "mssql.instance-wait-counters",
        "mssql.pool-operational",
        "mssql.pool-wait-counters",
        "mssql.shared-operational",
        "mssql.system-health-deadlocks",
        "postgres.instance-operational",
    ];

    let roster = culprit_portable_roster::builtin_roster();
    let (mut wrong, mut awaits, mut registered) = (Vec::new(), Vec::new(), Vec::new());
    let mut whole_server = Vec::new();
    for engine in roster.engines() {
        for (recipe, source, answer) in answers(engine) {
            let about_a_database = recipe.subjects.contains(&RecipeSubject::Database);
            let recipe = recipe.id;
            match answer {
                ScanUse::NotCollected => wrong.push(format!("{recipe} is collected, but its engine says it never is")),
                ScanUse::Shared if !is_shared(source) => wrong.push(format!("the host has no branch for {recipe}")),
                ScanUse::Registered => registered.push(recipe),
                ScanUse::AwaitsCheck(checks) => awaits.push((recipe, checks)),
                ScanUse::Read(()) | ScanUse::Shared if !about_a_database => whole_server.push(recipe),
                ScanUse::Read(()) | ScanUse::Shared | ScanUse::EvidenceOnly(_) => {}
            }
        }
    }
    awaits.sort();
    registered.sort();
    whole_server.sort();
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(registered, REGISTERED);
    assert_eq!(whole_server, WHOLE_SERVER);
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

    let (grants, found) = published(capture(native(MssqlDataset::StatementGrants))).await;
    let DerivedOutputCoverage::AwaitsCheck { checks } = grants else { panic!("{grants:?}") };
    assert_eq!(checks, ["memory-grant"]);
    assert!(found.is_empty());

    let (memory, found) = published(capture(native(MssqlDataset::MemoryFailures))).await;
    assert_eq!(memory, DerivedOutputCoverage::EvidenceOnly { used_for: EvidenceUse::Incidents });
    assert!(found.is_empty());
}

#[tokio::test]
async fn a_saved_postgres_slot_is_reported_only_while_it_holds_cleanup_back() {
    let (coverage, found) = published(cleanup_evidence(CleanupCase::TiedRetention)).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert!(!found.is_empty() && found.iter().all(|check| check == "held-cleanup"), "{found:?}");

    let (coverage, found) = published(cleanup_evidence(CleanupCase::QualifiedEmptyRetention)).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert!(found.is_empty(), "{found:?}");
}

/// A saved list of open transactions with one that is this old.
fn mysql_transaction(isolation: &str, seconds: u64) -> Capture {
    const SOURCE: &str = culprit_mysql_knowledge::operations::TRANSACTIONS;
    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    source.target = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.example.invalid", 3306, None).into();
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        records: 1,
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
        ..snapshot
    });
    let scope = MeasurementScope::Server;
    let gauge = |name: &str, value, unit| NativeCounterSample::gauge(name, value, unit, scope, SOURCE, name);
    let transaction = NativeCounterSet {
        identity: NativeIdentity::new("transaction-1"),
        scope,
        counters: vec![
            gauge("age_ms", seconds * 1000, CounterUnit::Milliseconds),
            gauge("rows_modified", 3, CounterUnit::Count),
        ],
        properties: [("isolation_level".into(), isolation.into()), ("session_id".into(), "42".into())].into(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let row = Observation::from_counters(SOURCE, transaction).unwrap();
    (source, vec![TelemetryRecord::Operational(row)])
}

#[tokio::test]
async fn a_saved_mysql_transaction_is_reported_when_it_is_old_and_surely_keeps_a_read_view() {
    for (isolation, seconds, expected) in [
        ("REPEATABLE READ", 2 * 3600, true),
        ("REPEATABLE READ", 60, false),
        // Whether a statement ran isn't saved, and only a running one keeps a read view here.
        ("READ COMMITTED", 2 * 3600, false),
    ] {
        let (coverage, found) = published(mysql_transaction(isolation, seconds)).await;
        assert_eq!(coverage, DerivedOutputCoverage::Evaluated, "{isolation}, {seconds} s");
        assert_eq!(found.iter().any(|check| check == "held-cleanup"), expected, "{isolation}, {seconds} s");
        assert!(expected || found.is_empty(), "{found:?}");
    }
}

/// The saved state of a SQL Server database with one sequence that has given out this number.
fn mssql_sequence(current: &str) -> Capture {
    let id = culprit_core::source_id::SEQUENCE_CAPACITY;
    let sources = vec![StateSourceCoverage::collected(id.into(), 1)];
    let sequence = SequenceCapacity {
        name: "dbo.order_no".into(),
        table: None,
        current: current.into(),
        increment: "1".into(),
        minimum: "1".into(),
        maximum: "2147483647".into(),
        cycles: false,
        allocated: true,
    };
    let row = Observation::sample(id, "dbo.order_no", ObservationBody::Sequence(sequence));
    (mssql_database_base(SnapshotDataset::Operational, sources, 1), vec![TelemetryRecord::Operational(row)])
}

#[tokio::test]
async fn a_saved_sequence_is_reported_near_its_end_without_the_tables_and_indexes() {
    let (coverage, found) = published(mssql_sequence("2147480000")).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert_eq!(found, ["sequence-capacity"]);

    let (coverage, found) = published(mssql_sequence("5000")).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert!(found.is_empty(), "{found:?}");
}

/// A link to a copy in another region that is this many seconds late.
fn geo_link(lag: u64) -> Capture {
    let (source, mut rows) = replication_evidence(ReplicationCase::MssqlGeoLink);
    let [TelemetryRecord::Replication(row)] = rows.as_mut_slice() else { panic!("one link") };
    let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::GeoLink(link))) = &mut row.fact else { panic!("a link") };
    link.lag_seconds = Some(Counter::new(lag));
    (source, rows)
}

#[tokio::test]
async fn a_saved_late_copy_is_reported_only_when_the_capture_before_shows_it_too() {
    // The findings about copies, and the state of the check with a reason if it couldn't answer.
    let judged = async |before: Option<Capture>, (source, rows): Capture| {
        let before = match before {
            Some(before) => {
                let (source, rows) = read_at(before, "11:50");
                Some(seal_between(source, rows, "2020-01-01T11:50:00Z", "2020-01-01T11:50:01Z").await)
            }
            None => None,
        };
        let now = seal_operational(source, rows).await;
        let output =
            policy().synthesize_captures(&now, &before.iter().collect::<Vec<_>>(), RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        let checks = &output.description.finding_evaluations.checks;
        let state = checks.iter().find(|state| state.check == "replica-lag").unwrap();
        let found: Vec<_> = output.findings.iter().filter(|row| row.finding.check == "replica-lag").collect();
        // A finding leads to the saved row of its copy.
        assert!(found.iter().all(|row| !row.inputs.is_empty()));
        (found.len(), state.status, state.reason.clone().unwrap_or_default())
    };
    let without_a_finding = |reason: String| (0, CheckStatus::InsufficientEvidence, reason);
    let unconfirmed = without_a_finding(t!("check.replica_lag.unconfirmed"));
    // The rows of the copies that were seen never prove that all are fine.
    let nothing_to_say = without_a_finding(t!("evidence.incomplete_coverage"));

    let cases: [fn() -> Capture; 3] = [
        || replication_evidence(ReplicationCase::PostgresSlots),
        || replication_evidence(ReplicationCase::MySqlChannel),
        || geo_link(7200),
    ];
    for (case, late) in cases.into_iter().enumerate() {
        assert_eq!(judged(None, late()).await, unconfirmed, "case {case}");
        let (found, status, _) = judged(Some(late()), late()).await;
        assert_eq!((found > 0, status), (true, CheckStatus::Findings), "case {case}");
    }

    assert_eq!(judged(Some(geo_link(0)), geo_link(7200)).await, unconfirmed);
    // Late before and in time now: there is nothing to confirm.
    assert_eq!(judged(Some(geo_link(7200)), geo_link(0)).await, nothing_to_say);
    assert_eq!(judged(None, geo_link(0)).await, nothing_to_say);
}
