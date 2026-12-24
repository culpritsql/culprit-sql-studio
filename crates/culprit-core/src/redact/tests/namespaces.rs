use super::{SnapshotDraft, redact_snapshot_in};

fn shared(input: &SnapshotDraft) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    redact_snapshot_in(&crate::test_support::snapshot(&roster, input)).unwrap()
}

#[test]
fn a_shared_copy_keeps_every_setting_without_its_passwords() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.json")).unwrap();
    let setting = |name: &str, value: &str, default: &str| culprit_model::catalog::Setting {
        name: name.into(),
        value: value.into(),
        default_value: Some(default.into()),
        scope: "server".into(),
    };
    snapshot.settings = vec![
        setting("log_error", "/var/log/mysql/error.log", ""),
        setting("a_setting_of_a_newer_server", "TABLE,FILE", "FILE"),
        setting("primary_conninfo", "host=replica-1 password=hunter2-canary", "password=hunter3-canary"),
    ];
    let projected = shared(&snapshot);
    assert_eq!(projected.settings[..2], snapshot.settings[..2]);
    assert!(projected.settings[2].value.contains("host=replica-1"));
    assert!(!serde_json::to_string(&projected).unwrap().contains("-canary"));
    assert_eq!(shared(&projected).settings, projected.settings);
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
