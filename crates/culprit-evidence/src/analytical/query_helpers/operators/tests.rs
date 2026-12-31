use super::*;
fn binding() -> QueryHelperBinding {
    let contract = Contract::new("pipeline".into(), "shard".into(), "warehouse".into(), "a".repeat(64)).unwrap();
    QueryHelperBinding::new(
        QueryHelperPolicy {
            name: "Pilot".into(),
            analyzer: ComponentVersion::package("checks", "1", None),
            rules_version: "rules-1".into(),
            history_from: "2026-11-01T00:00:00Z".into(),
            regression_checks: vec![culprit_model::CheckId::parse("slower").unwrap()],
        },
        &contract,
        &"b".repeat(64),
    )
    .unwrap()
}
fn assets(binding: &QueryHelperBinding) -> OperatorDeploymentAssets {
    configured(binding, "existing-plugin", |_| json!({"refId": "A"}), |_| json!({"refId": "A"})).unwrap()
}
#[test]
fn interpretation_changes_do_not_rename_alert_instances_but_foreign_namespaces_do() {
    let original = binding();
    let first = assets(&original);
    let mut replay = original.clone();
    replay.policy.rules_version = "new-rules".into();
    replay.policy.analyzer.version = Some("new-analyzer".into());
    replay.policy.history_from = "2026-11-02T00:00:00Z".into();
    let next = assets(&replay);
    assert_eq!(first.dashboard["uid"], next.dashboard["uid"]);
    let ids = |value: &Value| {
        value["groups"].as_array().unwrap().iter().map(|group| group["rules"][0]["uid"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(ids(&first.alerts), ids(&next.alerts));
    replay.recovery_store_id = "c".repeat(64);
    let foreign = assets(&replay);
    assert_ne!(first.dashboard["uid"], foreign.dashboard["uid"]);
    assert_ne!(ids(&first.alerts), ids(&foreign.alerts));
    replay.contract_id.clear();
    assert!(configured(&replay, "existing-plugin", |_| json!({}), |_| json!({})).is_err());
}
#[test]
fn imported_rules_are_paused_numeric_table_conditions_without_contact_points_or_silent_errors() {
    let result = assets(&binding());
    let groups = result.alerts["groups"].as_array().unwrap();
    assert_ne!(groups[0]["name"], groups[1]["name"]);
    let rules = groups.iter().flat_map(|group| group["rules"].as_array().unwrap()).collect::<Vec<_>>();
    assert_eq!(rules.len(), 2);
    assert_eq!(result.alerts["apiVersion"], 1);
    for rule in &rules {
        assert_eq!(rule["isPaused"], true);
        assert_eq!(rule["execErrState"], "Error");
        assert_eq!(rule["data"][1]["model"]["type"], "threshold");
        assert_eq!(rule["data"][1]["model"]["expression"], "A");
        assert!(rule.get("notification_settings").is_none());
        assert!(rule["uid"].as_str().unwrap().len() <= 40);
        assert_eq!(rule["labels"].as_object().unwrap().len(), 2);
    }
    assert_eq!(rules[0]["noDataState"], "OK");
    assert_eq!(rules[1]["noDataState"], "Alerting");
    assert!(configured(&binding(), "existing-plugin", |_| json!({}), |_| Value::Null).is_err());
}
#[test]
fn scoped_translations_change_presentation_without_changing_namespace_or_rule_identity() {
    let binding = binding();
    let english = culprit_model::i18n::scope("en", || assets(&binding));
    let spanish = culprit_model::i18n::scope("es", || assets(&binding));
    assert_ne!(english.dashboard["panels"][3]["title"], spanish.dashboard["panels"][3]["title"]);
    assert_eq!(english.dashboard["uid"], spanish.dashboard["uid"]);
    assert_eq!(english.alerts["groups"][0]["rules"][0]["uid"], spanish.alerts["groups"][0]["rules"][0]["uid"]);
}

#[test]
fn the_incident_rule_tells_operators_when_both_clocks_matter_and_when_news_expires() {
    let deployed = culprit_model::i18n::scope("en", || assets(&binding()));
    let incident = &deployed.alerts["groups"][0]["rules"][0];
    let guidance = incident["annotations"]["description"].as_str().unwrap();
    assert!(guidance.contains("more than 10 minutes before it arrived"), "{guidance}");
    assert!(guidance.contains("older than 24 hours when it arrives"), "{guidance}");
    assert_eq!(OperatorAlert::IncidentRecorded.looks_back_seconds(), 300);
    assert!(guidance.contains("last 5 minutes"), "{guidance}");
    assert!(guidance.contains("10 worst incidents"), "{guidance}");
    assert_eq!(OperatorAlert::DataUnavailable.looks_back_seconds(), 86_400);
}

/// The rule only finds what is new, so its alarm ends while most incidents still go on. Alerting systems then send
/// "resolved" with this same text.
#[test]
fn the_end_of_an_alarm_is_no_all_clear() {
    let deployed = culprit_model::i18n::scope("en", || assets(&binding()));
    let guidance = deployed.alerts["groups"][0]["rules"][0]["annotations"]["description"].as_str().unwrap();
    for says in [
        "ends 5 minutes after its incident arrived, whether or not the incident is over",
        "that is no all-clear: `culprit collect notify` says when an incident is over",
        "the server's incident has an alarm of its own",
    ] {
        assert!(guidance.contains(says), "{guidance}");
    }
}
