use culprit_core::telemetry::FleetInventory;
use culprit_model::{AuthKind, EngineId, Environment};
use culprit_native_collector::collector::fleet::onboarding::{
    OnboardingCandidate, OnboardingOptions, plan_inventory_in,
};
use culprit_protocol::collector_fleet::MonitoringPolicy;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn explicit_onboarding_assignments_round_trip_through_native_fleet_configuration() {
    let roster = crate::fixture_admission::fixture_roster();
    let owner = roster
        .engines()
        .find(|engine| engine.spec().abilities().sessions)
        .expect("fixture roster has a session-capable source");
    let candidate = OnboardingCandidate {
        alias: "orders".into(),
        engine: owner.id(),
        environment: Environment::Production,
        server_group: "cluster".into(),
        host: "database.example.invalid".into(),
        port: None,
        database: "orders".into(),
        user: None,
        auth: AuthKind::default(),
        options: Default::default(),
    };

    let plan = plan_inventory_in(
        &[candidate],
        &OnboardingOptions { explicit_query_history: true, ..Default::default() },
        roster,
    )
    .unwrap();
    let [shard] = plan.shards.as_slice() else { panic!("expected one shard") };

    let wire = serde_json::to_vec(&shard.inventory).unwrap();
    let inventory: FleetInventory = serde_json::from_slice(&wire).unwrap();
    assert_eq!(serde_json::to_vec(&inventory).unwrap(), wire);
    let native: MonitoringPolicy = serde_json::from_value(serde_json::to_value(&shard.monitoring).unwrap()).unwrap();
    native.validate(&inventory, &shard.shard).unwrap();
}

fn sample_candidate(alias: &str, engine: EngineId, server: &str, host: &str, db: &str) -> OnboardingCandidate {
    OnboardingCandidate {
        alias: alias.into(),
        engine,
        environment: Environment::Production,
        server_group: server.into(),
        host: host.into(),
        port: Some(1433),
        database: db.into(),
        user: None,
        auth: AuthKind::ENTRA,
        options: BTreeMap::from([("encrypt".into(), "True".into())]),
    }
}

#[test]
fn shared_server_databases_always_stay_in_one_admission_group_and_shard() {
    let candidates = vec![
        sample_candidate(
            "orders",
            culprit_model::EngineId::from_static("mssql"),
            "sql-pool-east",
            "sql-pool-east.database.windows.net",
            "orders",
        ),
        sample_candidate(
            "billing",
            culprit_model::EngineId::from_static("mssql"),
            "sql-pool-east",
            "sql-pool-east.database.windows.net",
            "billing",
        ),
        sample_candidate(
            "ledger",
            culprit_model::EngineId::from_static("mssql"),
            "sql-pool-east",
            "sql-pool-east.database.windows.net",
            "ledger",
        ),
        sample_candidate(
            "analytics",
            culprit_model::EngineId::from_static("postgres"),
            "pg-flex-west",
            "pg-flex-west.postgres.database.azure.com",
            "analytics",
        ),
    ];
    let plan = plan_inventory_in(
        &candidates,
        &OnboardingOptions { shard_count: 8, shard_prefix: "collector".into(), ..Default::default() },
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();

    assert_eq!(plan.total_targets, 4);
    let mut pool_shards = BTreeSet::new();
    let mut pool_groups = BTreeSet::new();
    for shard in &plan.shards {
        shard.monitoring.validate(&shard.inventory, &shard.shard).unwrap();
        for target in &shard.inventory.targets {
            if target.connection != "analytics" {
                pool_shards.insert(target.shard.clone());
                pool_groups.insert(target.admission_group.clone());
            }
        }
    }
    assert_eq!(pool_shards.len(), 1, "sibling databases on one server/pool must never split across shards");
    assert_eq!(pool_groups, BTreeSet::from(["mssql-sql-pool-east".to_string()]));
}

#[test]
fn duplicate_aliases_deduplicate_and_production_filter_counts_skipped() {
    let mut staging =
        sample_candidate("app", culprit_model::EngineId::from_static("postgres"), "pg-stg", "pg-stg.internal", "app");
    staging.environment = Environment::Staging;
    let mut dev =
        sample_candidate("app", culprit_model::EngineId::from_static("postgres"), "pg-dev", "pg-dev.internal", "app");
    dev.environment = Environment::Development;
    let prod =
        sample_candidate("app", culprit_model::EngineId::from_static("postgres"), "pg-prd", "pg-prd.internal", "app");

    let plan = plan_inventory_in(
        &[staging, dev, prod],
        &OnboardingOptions { include_production: false, ..Default::default() },
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    assert_eq!(plan.skipped_production, 1);
    assert_eq!(plan.total_targets, 2);
    let names: BTreeSet<_> = plan.shards[0].connections.keys().map(String::as_str).collect();
    assert_eq!(names, BTreeSet::from(["app", "app-2"]));
}
