use super::*;
use culprit_auth::CredentialResolver;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_model::error::Result;
use serde_json::json;

fn config(warehouse: &str, recovery: &str) -> EvidenceConfig {
    EvidenceConfig {
        pipeline: "pilot".into(),
        shard: "shard-0".into(),
        credentials: Default::default(),
        warehouse: EvidenceStoreConfig {
            provider: warehouse.into(),
            options: json!({"endpoint":"https://archive.invalid"}),
            credential: "archive-reader".into(),
        },
        recovery: culprit_warehouse::recovery_config::RecoveryConfig {
            provider: recovery.into(),
            options: culprit_warehouse::recovery_config::RecoveryOptions::from_entries([("bucket", "fixture-data")])
                .unwrap(),
            credential: "recovery-reader".into(),
        },
    }
}

struct PublicProjection;

impl EvidenceStoreProvider for PublicProjection {
    fn name(&self) -> &str {
        "fixture-reader"
    }
    fn configure(&self, _: &Value, _: &str, _: &dyn CredentialResolver) -> Result<Arc<dyn AnalyticalReadStore>> {
        panic!("settings must not open the warehouse")
    }
    fn archive_settings(&self, options: &Value, credential: &str) -> Result<Value> {
        Ok(json!({"endpoint": options["endpoint"], "profile": credential}))
    }
}

impl EvidenceRecoveryProvider for PublicProjection {
    fn name(&self) -> &str {
        "fixture-recovery"
    }
    fn configure(&self, _: &Value, _: &str, _: &dyn CredentialResolver) -> Result<Arc<dyn ObjectReadTransport>> {
        panic!("settings must not open recovery storage")
    }
    fn archive_settings(&self, options: &Value, credential: &str) -> Result<Value> {
        Ok(json!({"bucket": options["bucket"], "profile": credential}))
    }
}

#[test]
fn archive_settings_use_the_selected_read_registrations_without_credentials() {
    let runtime = EvidenceRuntime::empty(
        Arc::new(culprit_portable_roster::builtin_roster()),
        culprit_workspace::evidence::BuiltinWarehouseReplay::default(),
    )
    .with_evidence_store_provider(Arc::new(PublicProjection))
    .unwrap()
    .with_recovery_provider(Arc::new(PublicProjection))
    .unwrap();
    let (warehouse, recovery) = runtime.archive_settings(&config("fixture-reader", "fixture-recovery")).unwrap();
    assert_eq!(warehouse, json!({"endpoint":"https://archive.invalid","profile":"archive-reader"}));
    assert_eq!(recovery, json!({"bucket":"fixture-data","profile":"recovery-reader"}));
    for (store, recovery) in [("fixture_recovery", "fixture-recovery"), ("fixture-reader", "absent")] {
        assert!(runtime.archive_settings(&config(store, recovery)).is_err());
    }
    let mut bad_credential = config("fixture-reader", "fixture-recovery");
    bad_credential.recovery.credential = String::new();
    assert!(runtime.archive_settings(&bad_credential).is_err());
}

#[cfg(all(feature = "warehouse-adx", feature = "warehouse-clickhouse"))]
#[test]
fn adx_and_clickhouse_operator_packs_share_gold_views_freshness_stages_and_paused_alerts_without_rule_duplication() {
    use culprit_evidence::analytical::query_helpers::{QueryHelperBinding, QueryHelperPolicy};
    use culprit_evidence::delivery::contract::Contract;
    use culprit_model::ComponentVersion;
    use std::collections::BTreeSet;

    let policy = QueryHelperPolicy {
        name: "Pilot".into(),
        analyzer: ComponentVersion::package("culprit-checks", "0.5.6", Some("6809956f")),
        rules_version: "/retained-diagnosis-13".into(),
        history_from: "2026-11-01T00:00:00Z".into(),
        regression_checks: culprit_core::analysis::regression_checks(),
    };
    let adx_schema = culprit_store_adx::catalog::SchemaCatalog::new().unwrap();
    let ch_schema = culprit_store_clickhouse::catalog::SchemaCatalog::new().unwrap();
    let adx_contract =
        Contract::new("pilot".into(), "shard-0".into(), "adx:db".into(), adx_schema.digest().into()).unwrap();
    let ch_contract =
        Contract::new("pilot".into(), "shard-0".into(), "clickhouse:db".into(), ch_schema.digest().into()).unwrap();
    let store_id = "b".repeat(64);

    let runtime = culprit_workspace::evidence::builtin_runtime(Arc::new(culprit_portable_roster::builtin_roster()));
    let adx = runtime
        .query_assets(&config("adx", "s3"), QueryHelperBinding::new(policy.clone(), &adx_contract, &store_id).unwrap())
        .unwrap();
    let ch = runtime
        .query_assets(&config("clickhouse", "s3"), QueryHelperBinding::new(policy, &ch_contract, &store_id).unwrap())
        .unwrap();
    let adx_names: BTreeSet<&str> = adx.examples.iter().map(|ex| ex.name).collect();
    let ch_names: BTreeSet<&str> = ch.examples.iter().map(|ex| ex.name).collect();
    // A policy and arrival times that only Azure Data Explorer has, and the views as plain queries for a cluster where
    // nothing is installed.
    let adx_only = BTreeSet::from([
        "activity-freshness-standalone",
        "answer-standalone",
        "incident-freshness-standalone",
        "long-poll-gaps-standalone",
        "opt-in-adx-queued-batching",
        "poll-gaps-standalone",
        "query-store-interval-standalone",
        "query-store-runtime-standalone",
        "query-store-wait-standalone",
    ]);
    assert_eq!(&adx_names - &ch_names, adx_only);
    assert!(ch_names.is_subset(&adx_names));
    assert!(!adx.script.contains("ingestionbatching"));

    // Verify all three Gold tables and independent freshness/availability wrappers appear in both helper scripts,
    // with PublicationTimeKnown=false honesty and zero inline CPU/latency threshold detector duplication.
    for script in [&adx.script, &ch.script] {
        for gold in ["CulpritIncidentsV1", "CulpritFindingsV1", "CulpritChangesV1", "CulpritPublishedRangesV1"] {
            assert!(script.contains(gold), "helper script must consume {gold}");
        }
        assert!(script.contains("PublicationTimeKnown"));
        assert!(!script.contains("avg_cpu_percent >"), "warehouse helpers must not duplicate threshold detectors");
    }

    // The view of slower queries takes its checks from the list of checks, so a renamed one can't leave it empty.
    let checks = culprit_core::analysis::regression_checks();
    assert_eq!(checks, ["plan-regression", "regression", "unstable-query"]);
    assert!(checks.iter().all(|check| culprit_core::analysis::is_builtin_check_id(check.as_str())));
    let listed = |quote: char| checks.iter().map(|id| format!("{quote}{id}{quote}")).collect::<Vec<_>>().join(",");
    for (script, quote) in [(&adx.script, '"'), (&ch.script, '\'')] {
        let script = script.to_lowercase();
        assert_eq!(script.matches(&format!("checkid in ({quote}")).count(), 1, "only this view names checks");
        assert!(script.contains(&format!("checkid in ({})", listed(quote))), "{}", listed(quote));
    }

    for (store, pack) in [("adx", &adx.operator), ("clickhouse", &ch.operator)] {
        let panels = pack.dashboard["panels"].as_array().unwrap();
        assert_eq!(panels.len(), 8, "{store} dashboard must ship all 8 bounded operator panels");
        let groups = pack.alerts["groups"].as_array().unwrap();
        let rules: Vec<&serde_json::Value> =
            groups.iter().flat_map(|g| g["rules"].as_array().unwrap().iter()).collect();
        assert_eq!(rules.len(), 3, "{store} alert pack must ship 3 paused rules (incident, deadlock, availability)");
        assert!(
            rules.iter().all(|rule| rule["isPaused"] == serde_json::json!(true)),
            "{store} provisioned alert rules must start paused"
        );
        let serialized = serde_json::to_string(&pack.alerts).unwrap();
        for freshness_kind in
            ["diagnosis", "collection", "diagnosis-unavailable", "namespace-unavailable", "acquisition-unavailable"]
        {
            assert!(serialized.contains(freshness_kind), "{store} availability alert missing {freshness_kind}");
        }
    }
}
