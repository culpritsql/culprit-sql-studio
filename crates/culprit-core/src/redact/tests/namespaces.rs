use super::{SnapshotDraft, redact_snapshot_in};

fn shared(input: &SnapshotDraft) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    redact_snapshot_in(&crate::test_support::snapshot(&roster, input)).unwrap()
}

#[test]
fn shared_configuration_retains_measurements_and_declared_states_without_private_values() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.json")).unwrap();
    let setting = |name: &str, value: &str, default: &str| culprit_model::catalog::Setting {
        name: name.into(),
        value: value.into(),
        default_value: Some(default.into()),
        scope: "server".into(),
    };
    snapshot.settings = vec![
        setting("log_output", "TABLE,FILE", "private_destination"),
        setting("sort_buffer_size", "4MB", "2MB"),
        setting("slow_query_log", "off", "on"),
        setting("log_error", "/private_destination/error.log", ""),
        setting("log_output", "TABLE,private_destination", "FILE"),
    ];
    let projected = shared(&snapshot);
    let mut expected = snapshot.settings[..3].to_vec();
    expected[0].default_value = None;
    assert_eq!(projected.settings, expected);
    assert_eq!(shared(&projected).settings, expected);
    assert!(!serde_json::to_string(&projected).unwrap().contains("private_destination"));
}

#[test]
fn shared_settings_require_a_native_name_and_scope_before_accepting_a_measurement() {
    let fixtures = [
        (include_str!("../../../../../fixtures/mysql-demo.json"), "server", "max_connections"),
        (
            include_str!("../../../../../fixtures/mssql-demo.json"),
            "database",
            "query_store_options.current_storage_size_mb",
        ),
        (include_str!("../../../../../fixtures/postgres-demo.json"), "server", "shared_buffers"),
        (include_str!("../../../../../fixtures/postgres-demo.json"), "session", "work_mem"),
        (include_str!("../../../../../fixtures/postgres-demo.json"), "database", "datfrozenxid_age"),
        (include_str!("../../../../../fixtures/yugabyte-demo.json"), "node", "yb_bnl_batch_size"),
        (include_str!("../../../../../fixtures/yugabyte-demo.json"), "session", "work_mem"),
        (include_str!("../../../../../fixtures/sqlite-demo.json"), "database", "page_count"),
        (include_str!("../../../../../fixtures/yugabyte-demo.json"), "YSQL node", "yb_bnl_batch_size"),
        (include_str!("../../../../../fixtures/sqlite-demo.json"), "file", "page_count"),
        (include_str!("../../../../../fixtures/clickhouse-demo.json"), "server", ""),
    ];
    for (fixture, scope, name) in fixtures {
        let mut input: SnapshotDraft = serde_json::from_str(fixture).unwrap();
        let setting = |name: &str, scope: &str, value: &str| culprit_model::catalog::Setting {
            name: name.into(),
            value: value.into(),
            default_value: None,
            scope: scope.into(),
        };
        let expected = (!name.is_empty()).then(|| setting(name, scope, "42")).into_iter().collect::<Vec<_>>();
        input.settings = expected.clone();
        input.settings.extend([
            setting("private_setting_key", scope, "733181"),
            setting(name, "private_scope", "42"),
            setting("private_setting_key", scope, "on"),
            setting("application_name", scope, "733181"),
            setting("query_store_options.private_key", "database", "42"),
        ]);
        let projected = shared(&input);
        assert_eq!(projected.settings, expected, "{name}");
        assert_eq!(shared(&projected).settings, expected, "{name}");
        assert_eq!(input.settings.len(), expected.len() + 5);
    }
}

#[test]
fn native_statement_error_labels_cannot_be_borrowed_by_other_engines() {
    for fixture in [
        include_str!("../../../../../fixtures/mysql-demo.json"),
        include_str!("../../../../../fixtures/postgres-demo.json"),
        include_str!("../../../../../fixtures/yugabyte-demo.json"),
        include_str!("../../../../../fixtures/sqlite-demo.json"),
        include_str!("../../../../../fixtures/mssql-demo.json"),
        include_str!("../../../../../fixtures/clickhouse-demo.json"),
    ] {
        let mut input: SnapshotDraft = serde_json::from_str(fixture).unwrap();
        let queries = &mut input.workload.as_mut().unwrap().queries;
        queries[0].costs.get_or_insert_default().top_error = Some("1062 private-error-canary".into());
        queries[1].costs.get_or_insert_default().top_error = Some("1062x private-error-canary".into());
        let expected = if input.server.engine == culprit_portable_roster::engine_ids::MYSQL {
            culprit_mysql_knowledge::scan::error_label(1062)
        } else {
            culprit_model::REDACTED_PLACEHOLDER.into()
        };
        let projected = shared(&input);
        let queries = &projected.workload.as_ref().unwrap().queries;
        assert_eq!(queries[0].costs.as_ref().unwrap().top_error.as_deref(), Some(expected.as_str()));
        assert_eq!(queries[1].costs.as_ref().unwrap().top_error.as_deref(), Some(culprit_model::REDACTED_PLACEHOLDER));
        assert!(!serde_json::to_string(&projected).unwrap().contains("private-error-canary"));
    }
}

#[test]
fn a_shared_snapshot_preserves_the_native_replica_marker() {
    for (fixture, scope, role) in [
        (include_str!("../../../../../fixtures/mysql-demo.json"), "server", "replica"),
        (include_str!("../../../../../fixtures/mssql-demo.json"), "database", "readable-secondary"),
        (include_str!("../../../../../fixtures/postgres-demo.json"), "server", "standby"),
    ] {
        let mut input: SnapshotDraft = serde_json::from_str(fixture).unwrap();
        input.settings = vec![culprit_model::catalog::Setting {
            name: culprit_model::catalog::REPLICA_SETTING.into(),
            value: role.into(),
            default_value: None,
            scope: scope.into(),
        }];
        assert_eq!(shared(&input).settings, input.settings);
    }
}
