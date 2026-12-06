//! Pure, I/O-free static shard and admission-group planning for discovered database estates.
pub use culprit_collector::onboarding::{
    MAX_ONBOARDING_SHARDS, OnboardedConnection, OnboardingCandidate, OnboardingOptions, OnboardingPlan, PlannedShard,
    plan_inventory_in, slug_identifier, validate_onboarding_options,
};

#[cfg(test)]
fn plan_inventory(
    candidates: &[OnboardingCandidate],
    options: &OnboardingOptions,
) -> culprit_model::Result<OnboardingPlan> {
    plan_inventory_in(candidates, options, &culprit_portable_roster::builtin_roster())
}

#[cfg(test)]
mod tests {
    use super::{OnboardingCandidate, OnboardingOptions, plan_inventory, plan_inventory_in};
    use culprit_model::{AuthKind, EngineId, Environment, t};
    use std::collections::BTreeMap;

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
            auth: AuthKind::Entra,
            options: BTreeMap::from([("encrypt".into(), "True".into())]),
        }
    }

    #[test]
    fn scoped_inventory_refuses_an_excluded_engine_before_using_transport_facts() {
        let options = OnboardingOptions::default();
        let candidates = [sample_candidate(
            "orders",
            culprit_model::EngineId::from_static("mssql"),
            "orders",
            "orders.example.test",
            "orders",
        )];
        let saved = plan_inventory(&candidates, &options).unwrap();
        let scoped = plan_inventory_in(&candidates, &options, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(serde_json::to_vec(&saved).unwrap(), serde_json::to_vec(&scoped).unwrap());

        let roster =
            culprit_portable_roster::builtin_subset(&[culprit_model::EngineId::from_static("sqlite")]).unwrap();
        let error = plan_inventory_in(&candidates, &options, &roster).unwrap_err();
        let expected = roster.require(&candidates[0].engine).unwrap_err();
        assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));

        let blank =
            [sample_candidate("orders", culprit_model::EngineId::from_static("mssql"), "orders", "  ", "orders")];
        let error = plan_inventory_in(&blank, &options, &roster).unwrap_err();
        assert_eq!(error.message, t!("onboarding.no_targets"));
        assert!(error.hint.is_none());
    }
}
