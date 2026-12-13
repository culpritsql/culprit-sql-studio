use super::*;
use crate::{Workspace, store::Store};
use culprit_core::{ResolvedConnection, connection_security::ReviewedTlsMode};
use culprit_model::error::ErrorCode;
use culprit_model::{AuthKind, Environment};
use culprit_protocol::connection::ConnectionSpec;
use serde_json::json;

fn preview_dbeaver(ws: &Workspace, connections: Value) -> Vec<ImportCandidate> {
    preview_file(ws, ImportSource::Dbeaver, "data-sources.json", &json!({"connections": connections}).to_string())
}

fn preview_file(ws: &Workspace, source: ImportSource, name: &str, text: &str) -> Vec<ImportCandidate> {
    let input = tempfile::tempdir().unwrap();
    let file = input.path().join(name);
    std::fs::write(&file, text).unwrap();
    let scan = read_prepared_file_in(source, &file, ws.roster()).unwrap();
    ws.pending_imports.publish_scan(scan).unwrap()
}

fn selection(candidate: &ImportCandidate, alias: &str) -> ImportSelection {
    ImportSelection {
        candidate_id: candidate.candidate_id.clone().unwrap(),
        alias: alias.into(),
        environment: Environment::Staging,
    }
}

fn import_and_read(ws: &Workspace, candidate: &ImportCandidate, alias: &str) -> store::StoredConnection {
    ws.connections().save_reviewed_imports(&[selection(candidate, alias)]).unwrap();
    let stored = Store::new(ws.paths()).get(alias).unwrap();
    let review = candidate.review.as_ref().unwrap();
    let imported_mode = matches!(review.tls_mode, ReviewedTlsMode::Explicit { .. });
    let spec = stored.spec();
    let owner = ws.roster().require(&stored.engine).unwrap();
    let admitted = ResolvedConnection::open(&spec, owner).unwrap();
    assert_eq!(
        review,
        &ConnectionReview::from_preview_in(admitted, imported_mode, review.source_tls_not_imported).unwrap(),
        "{alias}"
    );
    #[cfg(all(feature = "connection-tls-tests", debug_assertions))]
    if let ReviewedTlsMode::Explicit { id, .. } | ReviewedTlsMode::Default { id, .. } = &review.tls_mode {
        assert_eq!(crate::connection::native_tls_mode(&stored.spec()), id, "{alias}");
    }
    stored
}

#[test]
fn preview_and_save_keep_entra_logins_for_postgres_and_mysql() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let candidates = preview_dbeaver(
        &ws,
        json!({
            "pg": {"provider": "postgresql", "name": "Postgres",
                "configuration": {"host": "orders.postgres.database.azure.com", "database": "orders",
                    "user": "owner_role", "auth-model": "entra", "password": "discard-this-password"}},
            "mysql": {"provider": "mysql", "name": "MySQL",
                "configuration": {"host": "orders.mysql.database.azure.com", "database": "orders",
                    "user": "owner_role", "auth-model": "entra", "password": "discard-this-password"}}
        }),
    );
    assert_eq!(candidates.len(), 2);
    for candidate in &candidates {
        let review = candidate.review.as_ref().unwrap();
        assert_eq!(review.auth, AuthKind::ENTRA);
        assert_eq!(review.user.as_deref(), Some("owner_role"));
        assert!(!serde_json::to_string(review).unwrap().contains("discard-this-password"));
        let stored = import_and_read(&ws, candidate, &candidate.alias);
        assert_eq!(stored.auth, AuthKind::ENTRA);
        assert_eq!(stored.user.as_deref(), Some("owner_role"));
    }
}

#[test]
fn next_line_before_mysql_disabled_uses_the_recognized_mode() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let candidates = preview_dbeaver(
        &ws,
        json!({
            "mysql": {"provider": "mysql", "name": "Events",
                "configuration": {"host": "events.example", "user": "reader",
                    "properties": {"ssl-mode": "\u{0085}DISABLED"}}}
        }),
    );
    let candidate = &candidates[0];
    let review = candidate.review.as_ref().unwrap();
    assert_eq!(
        review.tls_mode,
        ReviewedTlsMode::Explicit { id: "DISABLED".into(), label_key: "ui.connection_security.mode.disabled".into() }
    );
    assert!(review.weaker_than_default);
    let stored = import_and_read(&ws, candidate, "events");
    assert_eq!(stored.options["ssl-mode"], "DISABLED");
    let spec = stored.spec();
    let owner = ws.roster().require(&stored.engine).unwrap();
    let admitted = ResolvedConnection::open(&spec, owner).unwrap();
    assert_eq!(admitted.connection_security().unwrap().unwrap().effective_mode, "DISABLED");
}

#[test]
fn ipv6_looking_host_uses_the_remote_default_for_both_policies() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let candidates = preview_dbeaver(
        &ws,
        json!({
            "default": {"provider": "postgresql", "name": "Default",
                "configuration": {"host": "::1]#legacy", "database": "orders", "user": "reader"}},
            "prefer": {"provider": "postgresql", "name": "Prefer",
                "configuration": {"host": "::1]#legacy", "database": "events", "user": "reader",
                    "properties": {"sslmode": "prefer"}}}
        }),
    );
    assert_eq!(candidates.len(), 2);
    for candidate in &candidates {
        let review = candidate.review.as_ref().unwrap();
        assert_eq!(review.host, "::1]#legacy");
        if candidate.alias == "default" {
            assert_eq!(
                review.tls_mode,
                ReviewedTlsMode::Default {
                    id: "verify-full".into(),
                    label_key: "ui.connection_security.mode.verify_identity".into(),
                    local: false,
                }
            );
            assert!(!review.weaker_than_default);
        } else {
            assert_eq!(candidate.alias, "prefer");
            assert_eq!(
                review.tls_mode,
                ReviewedTlsMode::Explicit {
                    id: "prefer".into(),
                    label_key: "ui.connection_security.mode.preferred".into(),
                }
            );
            assert!(review.weaker_than_default);
        }
        let stored = import_and_read(&ws, candidate, &candidate.alias);
        assert_eq!(stored.host, "::1]#legacy");
        let spec = stored.spec();
        let owner = ws.roster().require(&stored.engine).unwrap();
        let admitted = ResolvedConnection::open(&spec, owner).unwrap();
        assert_eq!(admitted.connection_security().unwrap().unwrap().default_mode, "verify-full");
    }
}

#[test]
fn unknown_mode_imports_the_default_without_copying_raw_inputs() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let candidates = preview_dbeaver(
        &ws,
        json!({
            "mysql": {"provider": "mysql", "name": "Events",
                "configuration": {"host": "events.example", "user": "reader",
                    "properties": {"ssl-mode": "unrecognized-text", "ssl-ca": "/tmp/source-ca.pem",
                        "password": "discard-this-password"}}}
        }),
    );
    let candidate = &candidates[0];
    let review = candidate.review.as_ref().unwrap();
    assert_default(review, "VERIFY_IDENTITY", true);
    assert!(!candidate.options.contains_key("ssl-mode"));
    let json = serde_json::to_string(candidate).unwrap();
    for blocked in ["unrecognized-text", "source-ca.pem", "discard-this-password"] {
        assert!(!json.contains(blocked), "{json}");
    }
    let stored = import_and_read(&ws, candidate, "events");
    assert!(stored.options.is_empty());
}

#[test]
fn desktop_selection_rejects_full_rows_and_stale_identifiers() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let fixture = json!({
        "mssql": {"provider": "sqlserver", "name": "Orders",
            "configuration": {"host": "orders.example", "user": "reader", "port": "1433",
                "properties": {"encrypt": "true", "trustServerCertificate": "true",
                    "hostNameInCertificate": "cert.example", "applicationIntent": "ReadOnly"}}}
    });
    let candidates = preview_dbeaver(&ws, fixture.clone());
    let original = &candidates[0];
    let review = original.review.as_ref().unwrap();
    assert_eq!(review.trust_server_certificate, Some(true));
    assert_eq!(review.certificate_hostname.as_deref(), Some("cert.example"));
    assert_eq!(review.application_intent.as_deref(), Some("ReadOnly"));
    assert!(review.weaker_than_default);

    let mut preview = serde_json::to_value(original).unwrap();
    assert!(serde_json::from_value::<ImportSelection>(preview.clone()).is_err());
    preview["options"]["encrypt"] = json!("false");
    assert!(serde_json::from_value::<ImportSelection>(preview).is_err());
    let mut augmented = serde_json::to_value(selection(original, "orders")).unwrap();
    augmented["options"] = json!({"encrypt": "false"});
    assert!(serde_json::from_value::<ImportSelection>(augmented).is_err());

    let forged = ImportSelection { candidate_id: "unissued-id".into(), ..selection(original, "orders") };
    let invalid = ws.connections().save_reviewed_imports(&[forged]).unwrap_err();
    assert_eq!(invalid.code, ErrorCode::InvalidInput);
    assert!(!invalid.message.contains("unissued-id"));
    assert!(ws.connections().list().unwrap().is_empty());

    let candidates = preview_dbeaver(&ws, fixture);
    let stale = ws.connections().save_reviewed_imports(&[selection(original, "orders")]).unwrap_err();
    assert_eq!(stale.code, invalid.code);
    assert_eq!(stale.message, invalid.message);
    assert!(!stale.message.contains(&original.host));
    assert!(ws.connections().list().unwrap().is_empty());

    let current = &candidates[0];
    assert!(ws.connections().save_reviewed_discoveries(&[selection(current, "wrong-preview")]).is_err());
    let choice = json!({"candidate_id": current.candidate_id, "alias": "reviewed-orders", "environment": "staging"});
    assert_eq!(serde_json::to_value(selection(current, "reviewed-orders")).unwrap(), choice);
    ws.connections().save_reviewed_imports(&[serde_json::from_value(choice).unwrap()]).unwrap();
    let stored = Store::new(ws.paths()).get("reviewed-orders").unwrap();
    assert_eq!(stored.environment, Environment::Staging);
    assert_eq!(stored.host, current.host);
    assert_eq!(stored.options, current.options);
}

#[test]
fn cancelled_import_preserves_the_selection_until_a_successful_retry() {
    use culprit_model::{error::ErrorDetail, error_detail::CollectionStop};

    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let rows = preview_dbeaver(
        &ws,
        json!({"pg": {"provider": "postgresql", "name": "Orders", "configuration": {"host": "orders.example"}}}),
    );
    let choices = [selection(&rows[0], "orders")];
    let request = crate::RequestOperation::default();
    let cancellation = request.clone();
    crate::connection::batch_save_test::compete_once(move || assert!(cancellation.cancel_before_commit()));
    let cancelled = request.in_worker(|| ws.connections().save_reviewed_imports(&choices)).unwrap_err();
    assert_eq!(cancelled.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    assert!(ws.connections().list().unwrap().is_empty());

    let retry = crate::RequestOperation::default();
    retry.in_worker(|| ws.connections().save_reviewed_imports(&choices)).unwrap();
    assert!(!retry.cancel_before_commit());
    assert_eq!(ws.store.get("orders").unwrap().host, "orders.example");
    assert!(ws.connections().save_reviewed_imports(&[selection(&rows[0], "replay")]).is_err());
}

fn assert_default(review: &ConnectionReview, expected: &str, omitted: bool) {
    assert!(matches!(&review.tls_mode, ReviewedTlsMode::Default { id, .. } if id == expected), "{review:?}");
    assert_eq!(review.source_tls_not_imported, omitted, "{review:?}");
}

fn assert_explicit(ws: &Workspace, row: &ImportCandidate, key: &str, mode: &str) -> store::StoredConnection {
    let review = row.review.as_ref().unwrap();
    assert!(matches!(&review.tls_mode, ReviewedTlsMode::Explicit { id, .. } if id == mode), "{review:?}");
    let stored = import_and_read(ws, row, &row.alias);
    assert_eq!(stored.options.get(key).map(String::as_str), Some(mode));
    stored
}

#[test]
fn import_preview_is_bounded_expires_and_cannot_replay_or_mix_selections() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let fixture = json!({"pg": {"provider": "postgresql", "name": "Orders", "configuration": {"host": "localhost"}}});
    let rows = preview_dbeaver(&ws, fixture.clone());
    let row = &rows[0];
    assert!(ws.connections().save_reviewed_imports(&[selection(row, "one"), selection(row, "two")]).is_err());
    let mut invalid = row.clone();
    invalid.candidate_id = Some("unissued".into());
    assert!(ws.connections().save_reviewed_imports(&[selection(row, "one"), selection(&invalid, "two")]).is_err());
    assert!(ws.connections().list().unwrap().is_empty());
    assert_eq!(row.review.as_ref().unwrap().default_port, Some(5432));
    assert_eq!(row.review.as_ref().unwrap().port, None);
    assert!(import_and_read(&ws, row, "one").port.is_none());
    assert!(ws.connections().save_reviewed_imports(&[selection(row, "replay")]).is_err());

    let rows = preview_dbeaver(&ws, fixture.clone());
    ws.pending_imports.expire();
    assert!(ws.connections().save_reviewed_imports(&[selection(&rows[0], "expired")]).is_err());
    let rows = preview_dbeaver(&ws, fixture);
    let (stored, _) = prepare_in(&rows[0], crate::fixture_admission::fixture_roster()).unwrap();
    let prepared = PreparedImport { row: rows[0].clone(), stored };
    let oversize = vec![prepared.clone(); 513];
    assert!(ws.pending_imports.publish(oversize).is_err());
    assert!(ws.connections().save_reviewed_imports(&[selection(&rows[0], "old")]).is_err());

    let mut huge = prepared;
    huge.stored.host = "x".repeat(2 * 1024 * 1024);
    assert!(ws.pending_imports.publish(vec![huge]).is_err());
    assert_eq!(ws.connections().list().unwrap().len(), 1);
}

#[cfg(all(feature = "connection-tls-tests", debug_assertions))]
#[test]
fn every_imported_mode_reaches_the_native_parser_as_reviewed() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for (profile, scheme, driver, key, modes) in [
        (
            "pg",
            "jdbc:postgresql",
            "postgresql",
            "sslmode",
            &["disable", "prefer", "require", "verify-ca", "verify-full"][..],
        ),
        (
            "yb",
            "jdbc:yugabytedb",
            "yugabytedb",
            "sslmode",
            &["disable", "prefer", "require", "verify-ca", "verify-full"],
        ),
        (
            "mysql",
            "jdbc:mysql",
            "mysql.8",
            "sslMode",
            &["DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY"],
        ),
        ("sql", "jdbc:sqlserver", "sqlserver.ms", "encrypt", &["false", "true", "strict"]),
        ("ch", "clickhouse", "", "sslmode", &["disable", "verify-full"]),
    ] {
        for (index, &mode) in modes.iter().enumerate() {
            let alias = format!("{profile}-{index}");
            let port_suffix = if profile == "sql" {
                format!(";database=orders;user=reader;{key}={mode}")
            } else {
                format!("/orders?user=reader&amp;{key}={mode}")
            };
            let rows = preview_file(
                &ws,
                ImportSource::Datagrip,
                "dataSources.xml",
                &format!(
                    r#"<data-source name="{alias}"><driver-ref>{driver}</driver-ref>
                    <jdbc-url>{scheme}://orders.example{port_suffix}</jdbc-url></data-source>"#,
                ),
            );
            let row = &rows[0];
            assert_eq!(
                ws.roster().require(&row.engine).unwrap().spec().connection_security().unwrap().modes.len(),
                modes.len()
            );
            assert_explicit(&ws, row, if profile == "mysql" { "ssl-mode" } else { key }, mode);
            let stored = ws.store.get(&alias).unwrap();
            assert_eq!(crate::connection::native_tls_mode(&stored.spec()), mode);
        }
    }
}

#[test]
fn ads_vscode_dbeaver_and_datagrip_carry_declared_named_modes() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for (provider, mode_key, mode, stored_key, stored_mode) in [
        ("MSSQL", "encrypt", "Mandatory", "encrypt", "true"),
        ("PGSQL", "sslmode", "VERIFY-CA", "sslmode", "verify-ca"),
        ("YSQL", "sslmode", "VERIFY-FULL", "sslmode", "verify-full"),
        ("MYSQL", "sslMode", "VERIFY_CA", "ssl-mode", "VERIFY_CA"),
    ] {
        let name = format!("ads-{provider}");
        let fixture = json!({"datasource.connections": [{"providerName":provider, "options":{
            "connectionName": name, "host":"orders.example", "user":"reader", mode_key: mode
        }}]});
        let rows = preview_file(&ws, ImportSource::Ads, "settings.json", &fixture.to_string());
        assert_explicit(&ws, &rows[0], stored_key, stored_mode);
    }

    let fixture = json!({"mssql.connections":[{"profileName":"vsc", "server":"orders.example", "user":"reader",
        "encrypt":"Strict", "trustServerCertificate":true, "hostNameInCertificate":" cert.example ",
        "trustServerCertificateCA":"/etc/test/ca.pem"}]});
    let rows = preview_file(&ws, ImportSource::Vscode, "settings.json", &fixture.to_string());
    let row = &rows[0];
    let review = row.review.as_ref().unwrap();
    assert!(review.source_tls_not_imported);
    assert_eq!(review.trust_server_certificate, None);
    assert_eq!(review.certificate_hostname.as_deref(), Some("cert.example"));
    assert_eq!(review.ca_certificate, None);
    assert!(!review.weaker_than_default);
    let stored = assert_explicit(&ws, row, "encrypt", "strict");
    assert!(!stored.options.contains_key("trustServerCertificate"));
    assert_eq!(stored.options["hostNameInCertificate"], "cert.example");
    assert!(!stored.options.contains_key("trustServerCertificateCA"));

    let rows = preview_dbeaver(
        &ws,
        json!({
            "pg":{"provider":"postgresql","name":"pg","configuration":{"host":"orders.example","database":"pg",
                "handlers":{"transport":{"enabled":true,"properties":{"sslMode":"VERIFY-FULL"}}}}},
            "yb":{"provider":"yugabytedb","name":"yb","configuration":{"host":"orders.example","database":"yb",
                "properties":{"sslmode":"verify-ca"}}},
            "sql":{"provider":"sqlserver","name":"sql","configuration":{"host":"orders.example","database":"sql",
                "properties":{"encrypt":true,"trustServerCertificate":true}}}
        }),
    );
    for row in &rows {
        match row.alias.as_str() {
            "pg" => {
                assert_explicit(&ws, row, "sslmode", "verify-full");
            }
            "yb" => {
                assert_explicit(&ws, row, "sslmode", "verify-ca");
            }
            "sql" => {
                let review = row.review.as_ref().unwrap();
                assert_eq!(review.trust_server_certificate, Some(true));
                assert!(review.weaker_than_default);
                assert_eq!(assert_explicit(&ws, row, "encrypt", "true").options["trustServerCertificate"], "true");
            }
            other => panic!("unexpected source {other}"),
        }
    }

    let rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"
        <project><data-source name="xml-pg"><driver-ref>postgresql</driver-ref>
          <jdbc-url>jdbc:postgresql://orders.example/pg</jdbc-url>
          <driver-properties><property name="sslmode" value="VERIFY-FULL"/></driver-properties>
        </data-source><data-source name="xml-sql"><driver-ref>sqlserver</driver-ref>
          <jdbc-url>jdbc:sqlserver://orders.example;database=sql;encrypt=Optional</jdbc-url>
        </data-source></project>"#,
    );
    assert_explicit(&ws, &rows[0], "sslmode", "verify-full");
    assert_explicit(&ws, &rows[1], "encrypt", "false");
}

#[test]
fn mysql_family_named_vocabularies_are_canonical_without_driver_identification() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for (index, (mysql, maria)) in
        [("DISABLED", "disable"), ("REQUIRED", "trust"), ("VERIFY_CA", "verify-ca"), ("VERIFY_IDENTITY", "verify-full")]
            .into_iter()
            .enumerate()
    {
        let rows = preview_dbeaver(
            &ws,
            json!({
                "profile": {"provider":"mysql", "driver":"mysql8", "name":format!("mysql-{index}"),
                    "configuration":{"host":"orders.example","properties":{"sslMode":maria}}}
            }),
        );
        let review = rows[0].review.as_ref().unwrap();
        assert!(!review.source_tls_not_imported);
        assert_eq!(review.weaker_than_default, mysql != "VERIFY_IDENTITY");
        assert_explicit(&ws, &rows[0], "ssl-mode", mysql);

        let rows = preview_file(
            &ws,
            ImportSource::Datagrip,
            "dataSources.xml",
            &format!(
                r#"
            <data-source name="maria-{index}"><driver-ref>mariadb</driver-ref>
                <jdbc-url>jdbc:mariadb://orders.example/events?sslMode={mysql}</jdbc-url>
            </data-source>"#
            ),
        );
        assert_explicit(&ws, &rows[0], "ssl-mode", mysql);
    }
}

#[test]
fn conflicting_or_unrecognized_declared_tls_gets_the_default_and_undeclared_keys_are_ignored() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for (name, value, omitted) in [
        ("bool", "sslMode=true", true),
        ("digits", "sslMode=1", true),
        ("allow", "sslMode=allow", true),
        ("legacy", "useSSL=true", false),
        ("duplicate", "sslMode=DISABLED&amp;ssl_mode=VERIFY_CA", true),
        ("absent", "", false),
    ] {
        let rows = preview_file(
            &ws,
            ImportSource::Datagrip,
            "dataSources.xml",
            &format!(
                r#"
            <data-source name="{name}"><driver-ref>mariadb</driver-ref>
                <jdbc-url>jdbc:mariadb://orders.example/events?{value}</jdbc-url>
            </data-source>"#
            ),
        );
        assert_default(rows[0].review.as_ref().unwrap(), "VERIFY_IDENTITY", omitted);
        assert!(import_and_read(&ws, &rows[0], name).options.is_empty());
    }
    let rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"
        <project>
          <data-source name="jtds"><driver-ref>sqlserver.jb</driver-ref>
            <jdbc-url>jdbc:jtds:sqlserver://orders.example/orders;ssl=require</jdbc-url>
          </data-source>
          <data-source name="conflict"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://orders.example/orders?sslmode=verify-full</jdbc-url>
            <driver-properties><property name="sslmode" value="disable"/>
              <property name="sslrootcert" value="/etc/test/must-not-carry.pem"/></driver-properties>
          </data-source>
          <data-source name="agree"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://orders.example;database=items;encrypt=Mandatory</jdbc-url>
            <driver-properties><property name="encrypt" value="true"/></driver-properties>
          </data-source>
        </project>"#,
    );
    assert_default(rows[0].review.as_ref().unwrap(), "true", false);
    assert!(import_and_read(&ws, &rows[0], "jtds").options.is_empty());
    assert_default(rows[1].review.as_ref().unwrap(), "verify-full", true);
    assert!(import_and_read(&ws, &rows[1], "conflict").options.is_empty());
    assert!(!rows[2].review.as_ref().unwrap().source_tls_not_imported);
    assert_explicit(&ws, &rows[2], "encrypt", "true");

    let rows = preview_dbeaver(
        &ws,
        json!({
            "mysql":{"provider":"mysql","name":"dbeaver-conflict","configuration":{
                "configurationType":"URL","url":"jdbc:mysql://orders.example/events?sslMode=DISABLED",
                "properties":{"ssl-mode":"VERIFY_IDENTITY"}
            }},
            "hidden":{"provider":"mysql","name":"dbeaver-undeclared","configuration":{
                "host":"orders.example","database":"items","properties":{"serverSslCert":"never-copied", "useSSL":true},
                "handlers":{"ssl":{"enabled":true,"properties":{"ssl.sslMode":"VERIFY_IDENTITY"}}}
            }},
            "pg":{"provider":"postgresql","name":"pg-shorthand","configuration":{
                "configurationType":"URL","url":"jdbc:postgresql://orders.example/items?ssl=true"
            }}
        }),
    );
    for row in &rows {
        let omitted = row.alias == "dbeaver-conflict";
        assert_default(
            row.review.as_ref().unwrap(),
            if row.engine == culprit_portable_roster::engine_ids::MYSQL { "VERIFY_IDENTITY" } else { "verify-full" },
            omitted,
        );
        assert!(import_and_read(&ws, row, &row.alias).options.is_empty());
        assert!(!serde_json::to_string(row).unwrap().contains("never-copied"));
    }

    let rows = preview_dbeaver(
        &ws,
        json!({
            "one":{"provider":"postgresql","name":"duplicate-target-one","configuration":{
                "host":"orders.example","database":"orders","properties":{"sslmode":"verify-full"}
            }},
            "two":{"provider":"postgresql","name":"duplicate-target-two","configuration":{
                "host":"orders.example","database":"orders","properties":{"sslmode":"prefer"}
            }}
        }),
    );
    assert_eq!(rows.len(), 1);
    assert_default(rows[0].review.as_ref().unwrap(), "verify-full", true);
    assert!(import_and_read(&ws, &rows[0], "deduped-conflict").options.is_empty());
}

#[test]
fn certificate_options_ride_a_carried_mode_and_conflicts_drop_only_the_option() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let custom = absolute_test_ca("custom.pem");
    let one = absolute_test_ca("one.pem");
    let two = absolute_test_ca("two.pem");
    for (name, mode, ca_options, expected_ca, omitted) in [
        ("carried", "VERIFY_IDENTITY", json!({"SSL_CA":custom.as_str()}), Some(custom.as_str()), false),
        ("conflict", "VERIFY_IDENTITY", json!({"ssl_ca":one.as_str(),"ssl-ca":two.as_str()}), None, true),
        ("inline", "VERIFY_IDENTITY", json!({"ssl-ca":"-----BEGIN CERTIFICATE-----\nnever-copy-this"}), None, true),
        ("marker", "VERIFY_IDENTITY", json!({"ssl-ca":"rds"}), None, true),
        ("disabled", "DISABLED", json!({"ssl-ca":absolute_test_ca("disabled.pem")}), None, true),
    ] {
        let mut properties = ca_options;
        properties["sslMode"] = json!(mode);
        let rows = preview_dbeaver(
            &ws,
            json!({"profile":{"provider":"mysql","name":name,
            "configuration":{"host":"orders.example","properties":properties}}}),
        );
        let review = rows[0].review.as_ref().unwrap();
        assert_eq!(review.source_tls_not_imported, omitted);
        assert_eq!(review.ca_certificate.as_deref(), expected_ca);
        assert!(!review.bundled_rds_ca);
        assert!(!serde_json::to_string(&rows[0]).unwrap().contains("never-copy-this"));
        let stored = assert_explicit(&ws, &rows[0], "ssl-mode", mode);
        assert_eq!(stored.options.get("ssl-ca").map(String::as_str), expected_ca);
    }

    let rows = preview_dbeaver(
        &ws,
        json!({
            "only-override":{"provider":"sqlserver","name":"only-override","configuration":{
                "host":"orders.example","properties":{"trustServerCertificate":true,"hostNameInCertificate":"cert.example"}
            }}
        }),
    );
    let review = rows[0].review.as_ref().unwrap();
    assert_default(review, "true", true);
    assert_eq!(review.trust_server_certificate, None);
    assert_eq!(review.certificate_hostname, None);
    assert!(import_and_read(&ws, &rows[0], "only-override").options.is_empty());
}

#[test]
fn token_routes_store_and_review_the_connector_policy() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let rows = preview_dbeaver(
        &ws,
        json!({
            "pg":{"provider":"postgresql","name":"pg-token","configuration":{"host":"orders.postgres.database.azure.com",
                "user":"reader","auth-model":"entra","properties":{"sslmode":"prefer","sslrootcert":"/etc/test/ca.pem"}}},
            "mysql":{"provider":"mysql","name":"mysql-token","configuration":{"host":"orders.mysql.database.azure.com",
                "user":"reader","auth-model":"entra","properties":{"sslMode":"REQUIRED"}}},
            "sql":{"provider":"sqlserver","name":"sql-token","configuration":{"host":"orders.database.windows.net",
                "auth-model":"entra","properties":{"encrypt":false,"trustServerCertificate":true}}},
            "strict":{"provider":"sqlserver","name":"strict-token","configuration":{"host":"orders.database.windows.net",
                "database":"other","auth-model":"entra","properties":{"encrypt":"strict","trustServerCertificate":true}}},
        }),
    );
    assert_eq!(rows.len(), 4);
    for row in &rows {
        let review = row.review.as_ref().unwrap();
        assert_eq!(review.auth, AuthKind::ENTRA);
        assert!(review.source_tls_not_imported);
        assert!(!review.weaker_than_default);
        assert_eq!(review.trust_server_certificate, None);
        let (key, mode) = match row.alias.as_str() {
            "pg-token" => ("sslmode", "verify-full"),
            "mysql-token" => ("ssl-mode", "VERIFY_IDENTITY"),
            "sql-token" => ("encrypt", "true"),
            "strict-token" => ("encrypt", "strict"),
            other => panic!("unexpected source {other}"),
        };
        let stored = if row.alias == "strict-token" {
            assert_explicit(&ws, row, key, mode)
        } else {
            assert_default(review, mode, true);
            import_and_read(&ws, row, &row.alias)
        };
        assert_eq!(stored.options, BTreeMap::from([(key.into(), mode.into())]));
        assert_eq!(stored.auth, AuthKind::ENTRA);
    }
}

#[test]
fn competing_alias_rejects_the_whole_batch_without_retiring_ids() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let rows = preview_dbeaver(
        &ws,
        json!({
            "first":{"provider":"postgresql","name":"first","configuration":{"host":"first.example"}},
            "second":{"provider":"postgresql","name":"second","configuration":{"host":"second.example"}}
        }),
    );
    let store = Store::new(ws.paths());
    let (mut competing, _) = prepare_in(&rows[1], crate::fixture_admission::fixture_roster()).unwrap();
    competing.host = "competing.example".into();
    crate::connection::batch_save_test::compete_once(move || store.put("second", competing).unwrap());
    let error = ws
        .connections()
        .save_reviewed_imports(&[selection(&rows[0], "first"), selection(&rows[1], "second")])
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert!(error.message.contains("second"));
    assert!(ws.store.get_optional("first").unwrap().is_none());
    assert_eq!(ws.store.get("second").unwrap().host, "competing.example");

    let committed =
        ws.connections().save_reviewed_imports(&[selection(&rows[0], "first"), selection(&rows[1], "other")]).unwrap();
    assert_eq!(committed.len(), 2);
    assert!(committed.iter().all(|row| row.save_warning.is_none()));
    assert_eq!(ws.store.get("first").unwrap().host, "first.example");
    assert_eq!(ws.store.get("other").unwrap().host, "second.example");
    for row in &rows {
        assert!(ws.connections().save_reviewed_imports(&[selection(row, "replay")]).is_err());
    }
}

#[test]
fn ca_dependent_modes_preserve_the_effective_certificate_policy() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let custom = absolute_test_ca("ca.pem");
    for (provider, default_mode) in [("postgresql", "verify-full"), ("yugabytedb", "verify-full")] {
        for (name, ca_options, expected_mode, expected_ca, omitted) in [
            ("bare", json!({}), "require", None, false),
            ("custom", json!({"sslrootcert":custom.as_str()}), "verify-ca", Some(custom.as_str()), false),
            ("inline", json!({"sslrootcert":"-----BEGIN CERTIFICATE-----\nnever-copy-this"}), "verify-ca", None, true),
            ("system", json!({"sslrootcert":"system"}), "verify-ca", None, true),
        ] {
            let alias = format!("{provider}-{name}");
            let mut props = ca_options;
            props["sslmode"] = json!("require");
            let rows = preview_dbeaver(
                &ws,
                json!({"one":{"provider":provider,"name":alias,
                "configuration":{"host":"orders.example","properties":props}}}),
            );
            let review = rows[0].review.as_ref().unwrap();
            assert_eq!(review.weaker_than_default, expected_mode != default_mode);
            assert_eq!(review.ca_certificate.as_deref(), expected_ca);
            assert_eq!(review.source_tls_not_imported, omitted);
            let stored = assert_explicit(&ws, &rows[0], "sslmode", expected_mode);
            assert_eq!(stored.options.get("sslrootcert").map(String::as_str), expected_ca);
        }
    }

    let one = absolute_test_ca("one.pem");
    let two = absolute_test_ca("two.pem");
    let rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        &format!(
            r#"
        <data-source name="ca-conflict"><driver-ref>postgresql</driver-ref>
          <jdbc-url>jdbc:postgresql://orders.example/pg?sslmode=require&amp;sslrootcert={one}</jdbc-url>
          <driver-properties><property name="sslrootcert" value="{two}"/></driver-properties>
        </data-source>"#
        ),
    );
    let review = rows[0].review.as_ref().unwrap();
    assert!(review.source_tls_not_imported);
    assert!(review.weaker_than_default);
    assert_eq!(review.ca_certificate, None);
    assert_eq!(
        assert_explicit(&ws, &rows[0], "sslmode", "verify-ca").options,
        BTreeMap::from([("sslmode".into(), "verify-ca".into())])
    );
}

#[test]
fn declared_ca_cannot_be_combined_with_a_trust_bypass() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let rows = preview_dbeaver(
        &ws,
        json!({
            "sql":{"provider":"sqlserver","name":"sql","configuration":{"host":"orders.example","database":"sql",
                "properties":{"encrypt":true,"trustServerCertificate":true,"trustServerCertificateCA":"/etc/test/ca.pem"}}}
        }),
    );
    let review = rows[0].review.as_ref().unwrap();
    assert!(review.source_tls_not_imported);
    assert!(!review.weaker_than_default);
    assert_eq!(review.trust_server_certificate, None);
    assert_eq!(review.ca_certificate, None);
    let stored = assert_explicit(&ws, &rows[0], "encrypt", "true");
    assert!(!stored.options.contains_key("trustServerCertificateCA"));
    assert!(!stored.options.contains_key("trustServerCertificate"));
}

#[test]
fn raw_json_duplicate_tls_keys_are_compared_across_all_profile_layers() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for (source, name, template) in [
        (
            ImportSource::Ads,
            "settings.json",
            r#"{"datasource.connections":[{"providerName":"PGSQL",
            "options":{"host":"localhost","connectionName":"ads-conflict","sslmode":"verify-full","sslmode":"prefer"},
            "options":{"host":"localhost","connectionName":"ads-conflict","sslmode":"verify-full"}},
            {"providerName":"PGSQL","options":{"host":"localhost","dbname":"second","connectionName":"ads-agree",
            "sslmode":"verify-full","sslmode":"VERIFY-FULL"}}]}"#,
        ),
        (
            ImportSource::Vscode,
            "settings.json",
            r#"{"mssql.connections":[{"server":"localhost",
            "profileName":"vsc-conflict","encrypt":"true","encrypt":"Optional"}],
            "mssql.connections":[{"server":"localhost","profileName":"vsc-agree","database":"second",
            "encrypt":"Mandatory","encrypt":true}]}"#,
        ),
        (
            ImportSource::Dbeaver,
            "data-sources.json",
            r#"{"connections":{
            "one":{"provider":"postgresql","name":"db-conflict","configuration":{"host":"localhost",
                "properties":{"sslmode":"verify-full","sslmode":"prefer"}},
                "configuration":{"host":"localhost","properties":{"sslmode":"verify-full"}}},
            "two":{"provider":"postgresql","name":"db-agree","configuration":{"host":"localhost","database":"second",
                "properties":{"sslmode":"verify-full","sslmode":"VERIFY-FULL"},
                "properties":{"sslmode":"verify-full"}}}}}"#,
        ),
    ] {
        let rows = preview_file(&ws, source, name, template);
        assert_eq!(rows.len(), 2);
        for row in &rows {
            let mode = if source == ImportSource::Vscode { "true" } else { "verify-full" };
            let key = if source == ImportSource::Vscode { "encrypt" } else { "sslmode" };
            let review = row.review.as_ref().unwrap();
            if row.alias.ends_with("-conflict") {
                assert_default(review, if source == ImportSource::Vscode { "true" } else { "prefer" }, true);
                assert!(import_and_read(&ws, row, &row.alias).options.is_empty());
            } else {
                assert!(!review.source_tls_not_imported);
                assert_explicit(&ws, row, key, mode);
            }
        }
    }

    // Exercise conflicting declarations in separately repeated maps, not only repeated leaves.
    let rows = preview_file(
        &ws,
        ImportSource::Dbeaver,
        "data-sources.json",
        r#"{"connections":{"one":{
        "provider":"postgresql","name":"db-split","configuration":{"host":"localhost",
        "properties":{"sslmode":"verify-full"},"properties":{"sslmode":"prefer"}}}}}"#,
    );
    assert_default(rows[0].review.as_ref().unwrap(), "prefer", true);
    assert!(import_and_read(&ws, &rows[0], "db-split").options.is_empty());
}

#[test]
fn sql_server_source_tools_cannot_import_ca_files_or_trust_stores() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for (source, file, text) in [
        (
            ImportSource::Ads,
            "settings.json",
            r#"{"datasource.connections":[{"providerName":"MSSQL","options":{
            "server":"orders.example","connectionName":"ads-ca","encrypt":"Strict","serverCertificate":"/certs/ads.pem"}}]}"#,
        ),
        (
            ImportSource::Vscode,
            "settings.json",
            r#"{"mssql.connections":[{"server":"orders.example",
            "profileName":"vsc-ca","encrypt":"Strict","serverCertificate":"/certs/vscode.pem"}]}"#,
        ),
        (
            ImportSource::Dbeaver,
            "data-sources.json",
            r#"{"connections":{"one":{"provider":"sqlserver","name":"db-ca",
            "configuration":{"host":"orders.example","properties":{"encrypt":"strict","trustStore":"/certs/db.jks"}}}}}"#,
        ),
        (
            ImportSource::Datagrip,
            "dataSources.xml",
            r#"<data-source name="dg-ca"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://orders.example;encrypt=strict;serverCertificate=/certs/dg.pem</jdbc-url>
            <driver-properties><property name="trustStore" value="/certs/dg.jks"/></driver-properties></data-source>"#,
        ),
    ] {
        let rows = preview_file(&ws, source, file, text);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let review = row.review.as_ref().unwrap();
        assert_eq!(review.ca_certificate, None);
        assert!(!review.ca_extends_default_roots);
        assert!(!review.bundled_rds_ca);
        assert!(!serde_json::to_string(row).unwrap().contains("/certs/"));
        let stored = assert_explicit(&ws, row, "encrypt", "strict");
        assert_eq!(stored.options.len(), 1);
    }
}

#[test]
fn the_review_distinguishes_a_missing_source_mode_from_an_omitted_policy() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"<project>
        <data-source name="loopback"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://localhost/orders?ssl=true</jdbc-url></data-source>
        <data-source name="false-only"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://orders.example;trustServerCertificate=false</jdbc-url></data-source>
        <data-source name="false-mandatory"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://orders.example;database=second;encrypt=true;trustServerCertificate=false</jdbc-url>
        </data-source></project>"#,
    );
    let loopback = rows[0].review.as_ref().unwrap();
    assert_eq!(
        loopback.tls_mode,
        ReviewedTlsMode::Default {
            id: "prefer".into(),
            label_key: "ui.connection_security.mode.preferred".into(),
            local: true,
        }
    );
    assert!(!loopback.source_tls_not_imported);
    assert!(import_and_read(&ws, &rows[0], "loopback").options.is_empty());
    assert_default(rows[1].review.as_ref().unwrap(), "true", false);
    assert!(import_and_read(&ws, &rows[1], "false-only").options.is_empty());
    assert!(!rows[2].review.as_ref().unwrap().source_tls_not_imported);
    assert_eq!(assert_explicit(&ws, &rows[2], "encrypt", "true").options.len(), 1);
}

#[cfg(all(feature = "connection-tls-tests", debug_assertions))]
#[test]
fn mode_ca_applicability_matches_the_saved_row_and_connector() {
    use crate::connection::native_tls_uses_configured_ca;

    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
    let pg_modes = &[
        ("disable", "disable", false),
        ("prefer", "prefer", false),
        ("require", "verify-ca", true),
        ("verify-ca", "verify-ca", true),
        ("verify-full", "verify-full", true),
    ];
    for (index, (scheme, driver, key, ca_key, modes)) in [
        ("jdbc:postgresql", "postgresql", "sslmode", "sslrootcert", pg_modes.as_slice()),
        ("jdbc:yugabytedb", "yugabytedb", "sslmode", "sslrootcert", pg_modes.as_slice()),
        (
            "jdbc:mysql",
            "mysql",
            "ssl-mode",
            "ssl-ca",
            &[
                ("DISABLED", "DISABLED", false),
                ("PREFERRED", "PREFERRED", false),
                ("REQUIRED", "REQUIRED", false),
                ("VERIFY_CA", "VERIFY_CA", true),
                ("VERIFY_IDENTITY", "VERIFY_IDENTITY", true),
            ],
        ),
        (
            "jdbc:sqlserver",
            "sqlserver",
            "encrypt",
            "trustServerCertificateCA",
            &[("false", "false", false), ("true", "true", false), ("strict", "strict", false)],
        ),
        (
            "clickhouse",
            "",
            "sslmode",
            "sslrootcert",
            &[("disable", "disable", false), ("verify-full", "verify-full", true)],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for (mode_index, &(source_mode, effective, carried)) in modes.iter().enumerate() {
            let alias = format!("ca-{index}-{mode_index}");
            let target = if scheme == "jdbc:sqlserver" {
                "orders.example;database=orders;user=reader"
            } else {
                "reader@orders.example/orders"
            };
            let rows = preview_file(
                &ws,
                ImportSource::Datagrip,
                "dataSources.xml",
                &format!(
                    r#"
                <data-source name="{alias}"><driver-ref>{driver}</driver-ref>
                  <jdbc-url>{scheme}://{target}</jdbc-url>
                  <driver-properties><property name="{key}" value="{source_mode}"/>
                    <property name="{ca_key}" value="{ca}"/></driver-properties>
                </data-source>"#
                ),
            );
            let review = rows[0].review.as_ref().unwrap();
            assert_eq!(review.ca_certificate.as_deref(), carried.then_some(ca), "{driver} {source_mode}");
            assert_eq!(review.source_tls_not_imported, !carried, "{driver} {source_mode}");
            assert!(!review.ca_extends_default_roots);
            let stored = assert_explicit(&ws, &rows[0], key, effective);
            assert_eq!(stored.options.get(ca_key).map(String::as_str), carried.then_some(ca));
            assert_eq!(native_tls_uses_configured_ca(&stored.spec()), carried, "{driver} {source_mode}");
        }
    }
    assert!(
        ws.roster()
            .require(&culprit_portable_roster::engine_ids::SQLITE)
            .unwrap()
            .spec()
            .connection_security()
            .is_none()
    );
}

#[test]
fn import_omits_relative_ca_paths() {
    asserted_import_ca_policy("relative", "./ca.pem");
}

#[test]
fn import_omits_the_system_selector_for_every_engine() {
    asserted_import_ca_policy("system", "system");
}

fn absolute_test_ca(name: &str) -> String {
    let root = if cfg!(windows) { "C:/test" } else { "/test" };
    format!("{root}/{name}")
}

fn asserted_import_ca_policy(case: &str, omitted_ca: &str) {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let absolute =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../authentication/culprit-auth-aws/certs/rds-global-bundle.pem");
    for (scheme, driver, key, mode, ca_key, exclusive) in [
        ("jdbc:mysql", "mysql", "ssl-mode", "VERIFY_IDENTITY", "ssl-ca", true),
        ("clickhouse", "", "sslmode", "verify-full", "sslrootcert", true),
        ("jdbc:postgresql", "postgresql", "sslmode", "verify-full", "sslrootcert", true),
        ("jdbc:yugabytedb", "yugabytedb", "sslmode", "verify-full", "sslrootcert", true),
        ("jdbc:sqlserver", "sqlserver", "encrypt", "true", "trustServerCertificateCA", false),
    ] {
        let target = if scheme == "jdbc:sqlserver" {
            "orders.example;database=orders;user=reader"
        } else {
            "reader@orders.example/orders"
        };
        for (reference, ca, carried) in [(case, omitted_ca, false), ("absolute", absolute, exclusive)] {
            let alias = format!("{scheme}-{reference}").replace(':', "-");
            let rows = preview_file(
                &ws,
                ImportSource::Datagrip,
                "dataSources.xml",
                &format!(
                    r#"<data-source name="{alias}"><driver-ref>{driver}</driver-ref>
                      <jdbc-url>{scheme}://{target}</jdbc-url>
                      <driver-properties><property name="{key}" value="{mode}"/>
                        <property name="{ca_key}" value="{ca}"/></driver-properties>
                    </data-source>"#
                ),
            );
            let review = rows[0].review.as_ref().unwrap();
            assert_eq!(review.ca_certificate.as_deref(), carried.then_some(ca), "{scheme}, {reference}");
            assert_eq!(review.source_tls_not_imported, !carried, "{scheme}, {reference}");
            let stored = assert_explicit(&ws, &rows[0], key, mode);
            assert_eq!(stored.options.get(ca_key).map(String::as_str), carried.then_some(ca), "{scheme}, {reference}");
        }
    }
}

#[test]
fn raw_mode_spellings_do_not_widen_import_aliases() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"
        <project>
          <data-source name="sql-raw"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://orders.example;database=orders;encrypt=no</jdbc-url>
          </data-source>
          <data-source name="pg-raw"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://orders.example/orders?sslmode=allow</jdbc-url>
          </data-source>
          <data-source name="mysql-raw"><driver-ref>mariadb</driver-ref>
            <jdbc-url>jdbc:mariadb://orders.example/orders?sslmode=on</jdbc-url>
          </data-source>
        </project>"#,
    );
    for (row, mode, raw, raw_mode) in [
        (&rows[0], "true", "no", "false"),
        (&rows[1], "verify-full", "allow", "prefer"),
        (&rows[2], "VERIFY_IDENTITY", "on", "REQUIRED"),
    ] {
        let descriptor = ws.roster().require(&row.engine).unwrap().spec().connection_security().unwrap();
        assert_eq!(descriptor.raw_mode(raw).unwrap().value, raw_mode);
        assert!(descriptor.import_mode(raw).is_none());
        assert_default(row.review.as_ref().unwrap(), mode, true);
        assert!(import_and_read(&ws, row, &row.alias).options.is_empty());
    }
}

#[test]
fn import_classifies_url_options_reports_not_imported_keys_and_marks_unparseable_source_tls() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let long_key = format!("CANARY_LONG_{}", "k".repeat(60));
    let rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        &format!(
            r#"<project>
          <data-source name="pg-security-like"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://orders.example/shop?connect_timeout=CANARY_TMO&amp;trustServerCertificate=CANARY_SPOOF&amp;{long_key}=CANARY_LONG_VAL</jdbc-url>
          </data-source>
          <data-source name="mssql-conflict-intent"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://orders.example;database=shop;applicationIntent=ReadOnly;application intent=ReadWrite;MultiSubnetFailover=True</jdbc-url>
          </data-source>
          <data-source name="mssql-conflict-auth"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://conflict-auth.database.windows.net;database=shop;Authentication=ActiveDirectoryDefault;Authentication=SqlPassword</jdbc-url>
          </data-source>
          <data-source name="mssql-unsupported-auth"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://krb-auth.database.windows.net;database=shop;Authentication=Kerberos</jdbc-url>
          </data-source>
          <data-source name="mssql-hostile-auth"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://hostile-auth.database.windows.net;database=shop;Authentication=CANARY_HOSTILE_AUTH</jdbc-url>
          </data-source>
          <data-source name="pg-foreign-auth"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://foreign-auth.example/shop?authentication=entra</jdbc-url>
          </data-source>
          <data-source name="pg-url-creds"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://alice:CANARY_USERINFO_PASS@creds.example/shop?password=CANARY_QUERY_PASS&amp;region=us-east-1</jdbc-url>
          </data-source>
          <data-source name="mssql-url-pwd"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://pwd.example;database=shop;pwd=CANARY_ADO_PWD;applicationIntent=ReadOnly</jdbc-url>
          </data-source>
          <data-source name="pg-bad-tls-short-unsafe"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://badtls.example/shop?sslmode=verify-full&amp;sslmode=disable&amp;bad%0aCANARY_NL=v&amp;password:CANARY_COL=v</jdbc-url>
          </data-source>
        </project>"#
        ),
    );
    assert_eq!(rows.len(), 6, "conflicting/unsupported auth-selector rows must be skipped: {rows:?}");
    for skipped_alias in ["mssql-conflict-auth", "mssql-unsupported-auth", "mssql-hostile-auth"] {
        assert!(
            !rows.iter().any(|r| r.alias == skipped_alias),
            "{skipped_alias} must not appear as a coerced candidate"
        );
    }
    let skipped = ws.connections().last_import_skipped();
    assert_eq!(skipped.len(), 3, "preview must record typed skip notices for all 3 auth-selector skips: {skipped:?}");
    let conflict_notice = skipped.iter().find(|s| s.alias == "mssql-conflict-auth").unwrap();
    assert_eq!(conflict_notice.reason, ImportSkipReason::ConflictingAuthSelector);
    assert!(conflict_notice.message.contains("mssql-conflict-auth"));
    let krb_notice = skipped.iter().find(|s| s.alias == "mssql-unsupported-auth").unwrap();
    assert_eq!(krb_notice.reason, ImportSkipReason::UnsupportedAuthSelector { flow: Some("Kerberos".into()) });
    assert!(krb_notice.message.contains("Kerberos"));
    let hostile_notice = skipped.iter().find(|s| s.alias == "mssql-hostile-auth").unwrap();
    assert_eq!(hostile_notice.reason, ImportSkipReason::UnsupportedAuthSelector { flow: None });
    let skipped_json = serde_json::to_string(&skipped).unwrap();
    assert!(!skipped_json.contains("CANARY_HOSTILE_AUTH"), "unrecognised selector value leaked: {skipped_json}");

    // 1. Undeclared security-looking key keeps row + safe default TLS policy, names key in options_not_imported,
    // counts unsafe/overlong key in unnamed_options_not_imported, and never echoes any value or overlong key.
    let pg = rows.iter().find(|r| r.alias == "pg-security-like").unwrap();
    let pg_review = pg.review.as_ref().unwrap();
    assert_default(pg_review, "verify-full", false);
    assert!(!pg_review.weaker_than_default);
    assert!(pg.options.is_empty());
    let pg_json = serde_json::to_value(pg).unwrap();
    let not_imported: Vec<String> =
        pg_json.get("options_not_imported").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    assert!(not_imported.iter().any(|k| k == "connect_timeout"), "missing ignored key: {pg_json}");
    assert!(not_imported.iter().any(|k| k == "trustServerCertificate"), "missing undeclared key: {pg_json}");
    assert_eq!(pg_json.get("unnamed_options_not_imported").and_then(|v| v.as_u64()), Some(1), "{pg_json}");
    let pg_text = serde_json::to_string(pg).unwrap();
    for secret in ["CANARY_TMO", "CANARY_SPOOF", "CANARY_LONG_VAL", &long_key] {
        assert!(!pg_text.contains(secret), "leaked {secret}: {pg_text}");
    }

    // 2. Conflicting duplicate honoured non-TLS option is NOT imported and IS named in options_not_imported.
    let ms = rows.iter().find(|r| r.alias == "mssql-conflict-intent").unwrap();
    assert!(!ms.options.contains_key("applicationIntent"), "conflicting intent must not be imported");
    assert_eq!(ms.review.as_ref().unwrap().application_intent, None);
    let ms_json = serde_json::to_value(ms).unwrap();
    let ms_not_imported: Vec<String> =
        ms_json.get("options_not_imported").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    assert!(ms_not_imported.iter().any(|k| k == "applicationIntent"), "missing conflicted intent: {ms_json}");
    assert!(ms_not_imported.iter().any(|k| k.eq_ignore_ascii_case("MultiSubnetFailover")), "{ms_json}");

    // 3. Non-declaring engine auth key (PG ?authentication=entra): row kept, key named as not imported, never selects Entra.
    let pg_auth = rows.iter().find(|r| r.alias == "pg-foreign-auth").unwrap();
    assert_eq!(pg_auth.auth, AuthKind::PASSWORD);
    assert_eq!(pg_auth.review.as_ref().unwrap().auth, AuthKind::PASSWORD);
    assert!(pg_auth.options_not_imported.iter().any(|k| k == "authentication"), "{pg_auth:?}");

    // 4. URL credentials (userinfo, ?password=, ;pwd=) keep the row, never store or echo credentials,
    // and non-conflicting honoured options are kept and absent from options_not_imported.
    let pg_creds = rows.iter().find(|r| r.alias == "pg-url-creds").unwrap();
    assert_eq!(pg_creds.options.get("region").map(String::as_str), Some("us-east-1"));
    assert_eq!(pg_creds.review.as_ref().unwrap().aws_region.as_deref(), Some("us-east-1"));
    assert!(!pg_creds.options_not_imported.iter().any(|k| k == "region"), "{pg_creds:?}");
    let pg_creds_text = serde_json::to_string(pg_creds).unwrap();
    for secret in ["CANARY_USERINFO_PASS", "CANARY_QUERY_PASS"] {
        assert!(!pg_creds_text.contains(secret), "URL credential leaked `{secret}`: {pg_creds_text}");
    }

    let ms_pwd = rows.iter().find(|r| r.alias == "mssql-url-pwd").unwrap();
    assert_eq!(ms_pwd.options.get("applicationIntent").map(String::as_str), Some("ReadOnly"));
    assert_eq!(ms_pwd.review.as_ref().unwrap().application_intent.as_deref(), Some("ReadOnly"));
    assert!(!ms_pwd.options_not_imported.iter().any(|k| k.eq_ignore_ascii_case("applicationIntent")), "{ms_pwd:?}");
    let ms_pwd_text = serde_json::to_string(ms_pwd).unwrap();
    assert!(!ms_pwd_text.contains("CANARY_ADO_PWD"), "ADO pwd leaked: {ms_pwd_text}");

    // 5. Conflicting TLS falls back to product default with source_tls_not_imported, and short unsafe keys
    // are counted in unnamed_options_not_imported without ever echoing key text.
    let pg_bad = rows.iter().find(|r| r.alias == "pg-bad-tls-short-unsafe").unwrap();
    assert_default(pg_bad.review.as_ref().unwrap(), "verify-full", true);
    assert!(
        pg_bad.options_not_imported.is_empty(),
        "short unsafe keys must not be named: {:?}",
        pg_bad.options_not_imported
    );
    assert_eq!(pg_bad.unnamed_options_not_imported, 2);
    let pg_bad_text = serde_json::to_string(pg_bad).unwrap();
    for secret in ["CANARY_NL", "CANARY_COL"] {
        assert!(!pg_bad_text.contains(secret), "short unsafe key leaked `{secret}`: {pg_bad_text}");
    }

    // 6. R42b-M3 + R45a-H5: SourceTls::from_url marks omitted = true and leaves spec.options empty
    // when source_properties fails (malformed URL, unterminated `{`, unterminated quote, bare key, or #fragment),
    // paired with each URL's matching engine.
    for (engine, bad_url) in [
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            "jdbc:postgresql://orders.example/shop?sslmode=verify-full#frag",
        ),
        (culprit_portable_roster::engine_ids::MSSQL, "jdbc:sqlserver://orders.example#CANARY_FRAG"),
        (culprit_portable_roster::engine_ids::MSSQL, "jdbc:jtds:sqlserver://orders.example#CANARY_FRAG"),
        (culprit_portable_roster::engine_ids::MSSQL, "jdbc:sqlserver://orders.example;encrypt=true;unterminated={abc"),
        (culprit_portable_roster::engine_ids::MSSQL, "jdbc:sqlserver://orders.example;encrypt=true;app='unterminated"),
        (culprit_portable_roster::engine_ids::MSSQL, "jdbc:sqlserver://orders.example;encrypt=true;barekey"),
    ] {
        let mut spec =
            ConnectionSpec { engine: Some(engine.clone()), host: "orders.example".into(), ..Default::default() };
        let security = ws.roster().require(&engine).unwrap().spec().connection_security().unwrap();
        let tls = SourceTls::from_url(Some(bad_url));
        let result = tls.apply_in(&mut spec, Some(&security));
        assert!(result.omitted, "SourceTls::from_url must set omitted=true on malformed URL: {bad_url}");
        assert!(spec.options.is_empty(), "malformed URL must not carry any TLS option: {bad_url}: {:?}", spec.options);
    }
}

#[test]
fn round_45b_structured_properties_jtds_bare_flags_final_engine_and_dedupe_conflicts() {
    use culprit_portable_roster::engine_ids;

    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));

    // 1. R45b-H6: ADS JSON non-URL options classify honoured options (stored), TLS (SourceTls), and
    // unhonoured keys (named in options_not_imported without echoing values).
    let ads_rows = preview_file(
        &ws,
        ImportSource::Ads,
        "settings.json",
        r#"{"datasource.connections":[
            {"providerName":"MSSQL","options":{
                "connectionName":"ads-structured",
                "server":"orders.example",
                "database":"shop",
                "encrypt":"Strict",
                "serverCertificate":"/certs/ads.pem",
                "applicationIntent":"ReadOnly"
            }},
            {"providerName":"MYSQL","options":{
                "connectionName":"ads-mysql-ado",
                "connectionString":"Server=mysql-ado.example;Database=shop;ApplicationIntent=ReadOnly"
            }},
            {"providerName":"MYSQL","options":{
                "connectionName":"ads-mysql-jdbc",
                "connectionString":"jdbc:sqlserver://mysql-jdbc.example;Database=shop;ApplicationIntent=ReadOnly"
            }}
        ]}"#,
    );
    let ads_ms = ads_rows.iter().find(|r| r.alias == "ads-structured").expect("ads-structured row");
    assert_eq!(ads_ms.options.get("applicationIntent").map(String::as_str), Some("ReadOnly"));
    assert!(
        ads_ms.options_not_imported.iter().any(|k| k == "serverCertificate"),
        "ADS unhonoured serverCertificate must be named in options_not_imported: {ads_ms:?}"
    );
    assert!(!serde_json::to_string(ads_ms).unwrap().contains("/certs/ads.pem"));

    // R45b-H7 / R47b-H3: ADS MYSQL + ADO server properties (no URL scheme) classifies foreign ApplicationIntent
    // against MYSQL (keeping row, naming key); ADS MYSQL + explicit jdbc:sqlserver:// URL scheme disagrees with
    // MYSQL and is skipped with a typed ConflictingUrlEngine notice.
    let ads_ado = ads_rows.iter().find(|r| r.alias == "ads-mysql-ado").expect("ads-mysql-ado must not be dropped");
    assert_eq!(ads_ado.engine, engine_ids::MYSQL);
    assert!(!ads_ado.options.contains_key("applicationIntent"), "foreign option must not be stored");
    assert!(
        ads_ado.options_not_imported.iter().any(|k| k.eq_ignore_ascii_case("applicationIntent")),
        "foreign ApplicationIntent must be named in options_not_imported: {ads_ado:?}"
    );
    assert!(
        !ads_rows.iter().any(|r| r.alias == "ads-mysql-jdbc"),
        "conflicting explicit jdbc:sqlserver:// URL under MYSQL must be skipped, not guessed: {ads_rows:?}"
    );
    let ads_skipped = ws.connections().last_import_skipped();
    let jdbc_skip = ads_skipped
        .iter()
        .find(|s| s.alias == "ads-mysql-jdbc")
        .unwrap_or_else(|| panic!("ads-mysql-jdbc must emit a typed skip notice: {ads_skipped:?}"));
    assert_eq!(jdbc_skip.engine, engine_ids::MYSQL);
    assert_eq!(jdbc_skip.reason, ImportSkipReason::ConflictingUrlEngine { url_engine: engine_ids::MSSQL });

    // 2. R45b-H6 & R45b-H7: DBeaver configuration.properties and enabled handlers.*.properties go through
    // the same classifier (honoured stored, unhonoured named, foreign applicationIntent never dropped/crashing).
    let dbeaver_rows = preview_dbeaver(
        &ws,
        json!({
            "pg-props": {
                "provider": "postgresql",
                "name": "db-pg-props",
                "configuration": {
                    "host": "pg-props.example",
                    "database": "shop",
                    "properties": {
                        "region": "us-east-1",
                        "trustStore": "/certs/db.jks",
                        "applicationIntent": "ReadOnly"
                    },
                    "handlers": {
                        "ssl": {
                            "enabled": true,
                            "properties": {
                                "ssl.sslMode": "VERIFY_IDENTITY",
                                "customHandlerOpt": "CANARY_HANDLER_VAL"
                            }
                        }
                    }
                }
            }
        }),
    );
    assert_eq!(dbeaver_rows.len(), 1);
    let db_pg = &dbeaver_rows[0];
    assert_eq!(db_pg.options.get("region").map(String::as_str), Some("us-east-1"));
    assert!(!db_pg.options.contains_key("applicationIntent"));
    for expected in ["trustStore", "applicationIntent", "ssl.sslMode", "customHandlerOpt"] {
        assert!(
            db_pg.options_not_imported.iter().any(|k| k == expected),
            "DBeaver unhonoured property `{expected}` must be named: {:?}",
            db_pg.options_not_imported
        );
    }
    let db_pg_text = serde_json::to_string(db_pg).unwrap();
    for secret in ["/certs/db.jks", "CANARY_HANDLER_VAL"] {
        assert!(!db_pg_text.contains(secret), "DBeaver value `{secret}` leaked: {db_pg_text}");
    }

    // 3. R45b-H6 & R45b-H7: DataGrip <driver-properties>, cross-layer conflicts, jTDS ;props, and bare query flags.
    let dg_rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"<project>
            <data-source name="dg-props">
                <driver-ref>sqlserver</driver-ref>
                <jdbc-url>jdbc:sqlserver://dg-props.example;encrypt=strict</jdbc-url>
                <driver-properties>
                    <property name="trustStore" value="/certs/dg.jks"/>
                    <property name="applicationIntent" value="ReadOnly"/>
                </driver-properties>
            </data-source>
            <data-source name="dg-cross-conflict">
                <driver-ref>sqlserver</driver-ref>
                <jdbc-url>jdbc:sqlserver://dg-conflict.example;ApplicationIntent=ReadOnly</jdbc-url>
                <driver-properties>
                    <property name="applicationIntent" value="ReadWrite"/>
                </driver-properties>
            </data-source>
            <data-source name="dg-jtds">
                <driver-ref>sqlserver.jb</driver-ref>
                <jdbc-url>jdbc:jtds:sqlserver://reports.example:1433/reports;ssl=require;domain=CANARY_DOMAIN</jdbc-url>
            </data-source>
            <data-source name="dg-bare-flag">
                <driver-ref>postgresql</driver-ref>
                <jdbc-url>jdbc:postgresql://bareflag.example/shop?ssl</jdbc-url>
            </data-source>
            <data-source name="dg-honoured-pg">
                <driver-ref>postgresql</driver-ref>
                <jdbc-url>jdbc:postgresql://honoured.example/shop?region=us-east-1&amp;culprit_aggregate_freshness=2h</jdbc-url>
            </data-source>
        </project>"#,
    );
    let dg_props = dg_rows.iter().find(|r| r.alias == "dg-props").expect("dg-props");
    assert_eq!(dg_props.options.get("applicationIntent").map(String::as_str), Some("ReadOnly"));
    assert!(dg_props.options_not_imported.iter().any(|k| k == "trustStore"), "{dg_props:?}");
    assert!(!serde_json::to_string(dg_props).unwrap().contains("/certs/dg.jks"));

    let dg_conflict = dg_rows.iter().find(|r| r.alias == "dg-cross-conflict").expect("dg-cross-conflict");
    assert!(
        !dg_conflict.options.contains_key("applicationIntent"),
        "URL vs driver-properties conflict must omit applicationIntent: {:?}",
        dg_conflict.options
    );
    assert!(
        dg_conflict.options_not_imported.iter().any(|k| k.eq_ignore_ascii_case("applicationIntent")),
        "cross-layer conflict must name applicationIntent: {dg_conflict:?}"
    );

    let dg_jtds = dg_rows.iter().find(|r| r.alias == "dg-jtds").expect("dg-jtds");
    assert!(dg_jtds.options_not_imported.iter().any(|k| k == "ssl"), "jTDS ssl not named: {dg_jtds:?}");
    assert!(dg_jtds.options_not_imported.iter().any(|k| k == "domain"), "jTDS domain not named: {dg_jtds:?}");
    assert!(!serde_json::to_string(dg_jtds).unwrap().contains("CANARY_DOMAIN"));

    let dg_bare = dg_rows.iter().find(|r| r.alias == "dg-bare-flag").expect("bare query flag must NOT drop row");
    assert_eq!(dg_bare.unnamed_options_not_imported, 1, "bare query flag must be counted: {dg_bare:?}");
    assert!(dg_bare.review.as_ref().unwrap().source_tls_not_imported, "bare ?ssl query marks TLS omitted");

    let dg_honoured = dg_rows.iter().find(|r| r.alias == "dg-honoured-pg").expect("dg-honoured-pg");
    assert_eq!(dg_honoured.options.get("region").map(String::as_str), Some("us-east-1"));
    assert_eq!(dg_honoured.options.get("culprit_aggregate_freshness").map(String::as_str), Some("2h"));
    assert!(dg_honoured.options_not_imported.is_empty(), "{dg_honoured:?}");

    // 4. R45b-H7: DataGrip YugabyteDB profile on a Yugabyte-only roster must not fail looking up POSTGRES.
    let yb_home = tempfile::tempdir().unwrap();
    let yb_roster = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap());
    let yb_ws = Workspace::open_in(yb_home.path(), yb_roster);
    let yb_rows = preview_file(
        &yb_ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"<data-source name="yb-only"><driver-ref>yugabytedb</driver-ref>
           <jdbc-url>jdbc:postgresql://yb.example/shop?region=us-east-1</jdbc-url></data-source>"#,
    );
    assert_eq!(yb_rows.len(), 1, "YugabyteDB profile must survive on a Yugabyte-only roster");
    assert_eq!(yb_rows[0].engine, engine_ids::YUGABYTE);

    // 5. R45b-M2: dedupe must conflict-check honoured options instead of silent first-wins.
    let dedupe_rows = preview_file(
        &ws,
        ImportSource::Datagrip,
        "dataSources.xml",
        r#"<project>
            <data-source name="dup-one">
                <driver-ref>postgresql</driver-ref>
                <jdbc-url>jdbc:postgresql://dedupe.example/shop?region=us-east-1</jdbc-url>
            </data-source>
            <data-source name="dup-two">
                <driver-ref>postgresql</driver-ref>
                <jdbc-url>jdbc:postgresql://dedupe.example/shop?region=eu-west-1</jdbc-url>
            </data-source>
            <data-source name="dup-conflict-first">
                <driver-ref>postgresql</driver-ref>
                <jdbc-url>jdbc:postgresql://dedupe2.example/shop?region=us-east-1&amp;region=ap-south-1</jdbc-url>
            </data-source>
            <data-source name="dup-conflict-second">
                <driver-ref>postgresql</driver-ref>
                <jdbc-url>jdbc:postgresql://dedupe2.example/shop?region=eu-west-1</jdbc-url>
            </data-source>
        </project>"#,
    );
    assert_eq!(dedupe_rows.len(), 2);
    for host in ["dedupe.example", "dedupe2.example"] {
        let row = dedupe_rows.iter().find(|r| r.host == host).unwrap();
        assert!(
            !row.options.contains_key("region"),
            "dedupe must omit conflicting honoured option on {host}: {:?}",
            row.options
        );
        assert!(
            row.options_not_imported.iter().any(|k| k == "region"),
            "dedupe must name conflicting option `region` on {host}: {row:?}"
        );
    }
}

#[test]
fn round_47b_conflicting_url_engine_dbeaver_url_props_conflict_and_pending_clear() {
    use culprit_portable_roster::engine_ids;

    // 1. R47b-H3 & R47b-M3: explicit URL scheme disagreeing with picked engine (other than Yugabyte/Postgres)
    // is skipped with a typed notice on BOTH full roster and MySQL-only roster — never guessed or silently dropped,
    // and never derives ENTRA on MySQL from an MSSQL-only key.
    let ads_mismatch = r#"{"datasource.connections":[
        {"providerName":"MYSQL","options":{
            "connectionName":"ads-mysql-sqlserver-url",
            "connectionString":"jdbc:sqlserver://db.mysql.database.azure.com;Database=shop;Authentication=ActiveDirectoryDefault;ApplicationIntent=ReadOnly"
        }}
    ]}"#;
    let dbeaver_mismatch = json!({
        "mysql-sqlserver-url": {
            "provider": "mysql",
            "name": "db-mysql-sqlserver-url",
            "configuration": {
                "configurationType": "URL",
                "url": "jdbc:sqlserver://db.mysql.database.azure.com;Database=shop;Authentication=ActiveDirectoryDefault;ApplicationIntent=ReadOnly"
            }
        },
        "mysql-jtds-url": {
            "provider": "mysql",
            "name": "db-mysql-jtds-url",
            "configuration": {
                "configurationType": "URL",
                "url": "jdbc:jtds:sqlserver://reports.example/shop"
            }
        }
    });
    let datagrip_mismatch = r#"<project>
        <data-source name="dg-mysql-sqlserver-url">
            <driver-ref>mysql</driver-ref>
            <jdbc-url>jdbc:sqlserver://db.mysql.database.azure.com;Database=shop;Authentication=ActiveDirectoryDefault;ApplicationIntent=ReadOnly</jdbc-url>
        </data-source>
    </project>"#;

    for (roster_label, roster) in [
        ("full-roster", std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
        (
            "mysql-only-roster",
            std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap()),
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), roster);

        let ads_rows = preview_file(&ws, ImportSource::Ads, "settings.json", ads_mismatch);
        assert!(ads_rows.is_empty(), "{roster_label}: ADS conflicting URL scheme must be skipped: {ads_rows:?}");
        let ads_skipped = ws.connections().last_import_skipped();
        assert_eq!(ads_skipped.len(), 1, "{roster_label}: ADS conflicting URL scheme must not vanish silently");
        assert_eq!(ads_skipped[0].alias, "ads-mysql-sqlserver-url", "{roster_label}");
        assert_eq!(ads_skipped[0].engine, engine_ids::MYSQL, "{roster_label}");
        assert_eq!(
            ads_skipped[0].reason,
            ImportSkipReason::ConflictingUrlEngine { url_engine: engine_ids::MSSQL },
            "{roster_label}"
        );

        let db_rows = preview_dbeaver(&ws, dbeaver_mismatch.clone());
        assert!(db_rows.is_empty(), "{roster_label}: DBeaver conflicting URL schemes must be skipped: {db_rows:?}");
        let db_skipped = ws.connections().last_import_skipped();
        assert_eq!(db_skipped.len(), 2, "{roster_label}: DBeaver conflicting URL schemes must emit 2 notices");
        for alias in ["db-mysql-sqlserver-url", "db-mysql-jtds-url"] {
            let notice = db_skipped
                .iter()
                .find(|s| s.alias == alias)
                .unwrap_or_else(|| panic!("{roster_label}: missing skip notice for {alias} in {db_skipped:?}"));
            assert_eq!(notice.engine, engine_ids::MYSQL, "{roster_label}: {alias}");
            assert_eq!(
                notice.reason,
                ImportSkipReason::ConflictingUrlEngine { url_engine: engine_ids::MSSQL },
                "{roster_label}: {alias}"
            );
        }

        let dg_rows = preview_file(&ws, ImportSource::Datagrip, "dataSources.xml", datagrip_mismatch);
        assert!(dg_rows.is_empty(), "{roster_label}: DataGrip conflicting URL scheme must be skipped: {dg_rows:?}");
        let dg_skipped = ws.connections().last_import_skipped();
        assert_eq!(dg_skipped.len(), 1, "{roster_label}: DataGrip conflicting URL scheme must emit notice");
        assert_eq!(dg_skipped[0].alias, "dg-mysql-sqlserver-url", "{roster_label}");
        assert_eq!(dg_skipped[0].engine, engine_ids::MYSQL, "{roster_label}");
        assert_eq!(
            dg_skipped[0].reason,
            ImportSkipReason::ConflictingUrlEngine { url_engine: engine_ids::MSSQL },
            "{roster_label}"
        );
    }

    // 2. R47b-M2: DBeaver URL vs configuration.properties conflict omits the honoured option and names it.
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let conflict_rows = preview_dbeaver(
        &ws,
        json!({
            "pg-url-props-conflict": {
                "provider": "postgresql",
                "name": "db-pg-url-conflict",
                "configuration": {
                    "configurationType": "URL",
                    "url": "jdbc:postgresql://pg-url-conflict.example/shop?region=us-east-1",
                    "properties": {
                        "region": "eu-west-1"
                    }
                }
            }
        }),
    );
    assert_eq!(conflict_rows.len(), 1);
    assert!(
        !conflict_rows[0].options.contains_key("region"),
        "URL vs DBeaver properties conflict must omit region: {:?}",
        conflict_rows[0].options
    );
    assert!(
        conflict_rows[0].options_not_imported.iter().any(|k| k == "region"),
        "URL vs DBeaver properties conflict must name region: {:?}",
        conflict_rows[0].options_not_imported
    );

    // 3. R47b-M2: PendingImports clears stale skipped notices on expiration AND on failed publish.
    let skipped_scan = r#"<project>
        <data-source name="krb-skip"><driver-ref>sqlserver</driver-ref>
            <jdbc-url>jdbc:sqlserver://krb.database.windows.net;database=shop;Authentication=Kerberos</jdbc-url>
        </data-source>
    </project>"#;
    let _ = preview_file(&ws, ImportSource::Datagrip, "dataSources.xml", skipped_scan);
    assert_eq!(ws.connections().last_import_skipped().len(), 1, "skipped notice published");
    ws.pending_imports.expire();
    assert!(
        ws.connections().last_import_skipped().is_empty(),
        "expired import scan must not retain stale skipped notices"
    );

    let _ = preview_file(&ws, ImportSource::Datagrip, "dataSources.xml", skipped_scan);
    assert_eq!(ws.connections().last_import_skipped().len(), 1, "skipped notice published before failed publish");
    // Build a >512-row scan so PendingPreview::publish fails with preview_too_large.
    let over_cap_dir = tempfile::tempdir().unwrap();
    let over_cap_path = over_cap_dir.path().join("over-cap.xml");
    let mut xml = String::from("<project>");
    for idx in 0..513 {
        xml.push_str(&format!(
            r#"<data-source name="pg-{idx}"><driver-ref>postgresql</driver-ref><jdbc-url>jdbc:postgresql://pg-{idx}.example/shop</jdbc-url></data-source>"#
        ));
    }
    xml.push_str("</project>");
    std::fs::write(&over_cap_path, xml).unwrap();
    let over_cap_scan = read_prepared_file_in(ImportSource::Datagrip, &over_cap_path, ws.roster()).unwrap();
    assert!(
        ws.pending_imports.publish_scan(over_cap_scan).is_err(),
        "513 candidates must fail PendingPreview::publish"
    );
    assert!(ws.connections().last_import_skipped().is_empty(), "failed publish_scan must clear stale skipped notices");
}
