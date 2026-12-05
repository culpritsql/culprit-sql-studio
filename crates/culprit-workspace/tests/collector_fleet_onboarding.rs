use culprit_collector::fleet::onboarding::{OnboardingCandidate, OnboardingOptions, plan_inventory_in};
use culprit_core::telemetry::{FleetInventory, MonitoringPolicy};
use culprit_model::{AuthKind, Environment};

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
