use super::{AuthKind, ConnectionSecurity, ConnectionSpec};
use culprit_model::{EngineId, Environment, error::Error, t};
use std::collections::BTreeMap;

fn spec(engine: EngineId) -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(engine),
        host: "db.example.com".into(),
        environment: Environment::Production,
        ..Default::default()
    }
}

#[test]
fn applying_settings_refuses_a_mismatched_admitted_engine_without_mutating_the_spec() {
    let owner =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let mut connection = spec(culprit_portable_roster::engine_ids::MYSQL);
    connection.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
    let expected = crate::ResolvedConnection::open(&connection, owner).err().unwrap();
    let before = connection.options.clone();
    let error = ConnectionSecurity::default().apply_in(&mut connection, owner).unwrap_err();
    assert_eq!((error.code, error.message), (expected.code, expected.message));
    assert_eq!(connection.options, before);
    assert_eq!(connection.engine, Some(culprit_portable_roster::engine_ids::MYSQL));
}

#[test]
fn every_provider_describes_its_security_and_defaults() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let mut remote = spec(engine.clone());
        let Some(facts) = fixture_owner.spec().connection_security() else {
            assert!(!fixture_owner.spec().abilities().sessions);
            assert!(crate::test_support::connection(&roster, &remote).connection_security().unwrap().is_none());
            continue;
        };
        let info = crate::test_support::connection(&roster, &remote).connection_security().unwrap().unwrap();
        let default = facts.mode(&info.effective_mode).unwrap();
        assert!(default.verifies_identity && !default.allows_plaintext, "{engine:?}");
        remote.host = "localhost".into();
        assert_eq!(
            crate::test_support::connection(&roster, &remote).connection_security().unwrap().unwrap().default_mode,
            facts.local_default_mode
        );
        for mode in &facts.modes {
            assert_eq!(facts.mode(&mode.value.to_ascii_lowercase()).unwrap().value, mode.value);
        }
    }
}

#[test]
fn import_weaker_policy_compares_every_descriptor_mode_pair() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let expected: &[(&str, u8)] = match engine {
            ref owner if *owner == culprit_portable_roster::engine_ids::MSSQL => {
                &[("false", 1), ("true", 4), ("strict", 4)]
            }
            ref owner
                if *owner == culprit_portable_roster::engine_ids::POSTGRES
                    || *owner == culprit_portable_roster::engine_ids::YUGABYTE =>
            {
                &[("disable", 0), ("prefer", 1), ("require", 2), ("verify-ca", 3), ("verify-full", 4)]
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => {
                &[("DISABLED", 0), ("PREFERRED", 1), ("REQUIRED", 2), ("VERIFY_CA", 3), ("VERIFY_IDENTITY", 4)]
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE => {
                &[("disable", 0), ("verify-full", 4)]
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::SQLITE => &[],
            _ => unreachable!("fixture owner outside the built-in roster"),
        };
        let Some(security) = fixture_owner.spec().connection_security() else {
            assert!(expected.is_empty(), "{engine:?}");
            continue;
        };
        assert_eq!(security.modes.len(), expected.len(), "{engine:?}");
        for &(mode, level) in expected {
            for &(default, default_level) in expected {
                let selected = security.mode(mode).unwrap();
                let baseline = security.mode(default).unwrap();
                assert_eq!(
                    selected.is_weaker_than(baseline, false),
                    level < default_level,
                    "{engine:?}: {mode} compared with {default}"
                );
                assert!(selected.is_weaker_than(baseline, true), "{engine:?}: {mode} with a trust override");
            }
        }
    }
}

fn sample_declared_non_security_option(profile: &culprit_model::Profile) -> Option<(&'static str, &'static str)> {
    if let Some(&(_, canonical)) = profile.connection_options().first() {
        Some((canonical, "fixture-value"))
    } else if let Some(region) = profile.auth_option(culprit_model::auth_kind::AWS_REGION_OPTION) {
        Some((region, "eu-west-1"))
    } else {
        None
    }
}

#[test]
fn compatible_structured_security_keeps_each_descriptor_option_spelling() {
    let roster = culprit_portable_roster::builtin_roster();
    let cases = [
        (culprit_portable_roster::engine_ids::MSSQL, "encrypt", "true", "trustServerCertificateCA"),
        (culprit_portable_roster::engine_ids::POSTGRES, "sslmode", "verify-full", "sslrootcert"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "sslmode", "verify-full", "sslrootcert"),
        (culprit_portable_roster::engine_ids::MYSQL, "ssl-mode", "VERIFY_IDENTITY", "ssl-ca"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "sslmode", "verify-full", "sslrootcert"),
    ];
    assert_eq!(
        roster
            .engines()
            .filter(|engine| engine.spec().connection_security().is_some())
            .map(|owner| owner.id())
            .collect::<Vec<_>>(),
        cases.clone().map(|(engine, _, _, _)| engine),
    );
    for (engine, mode_key, mode, ca_key) in cases {
        let owner = crate::test_support::engine(&roster, &engine);
        let extra = sample_declared_non_security_option(owner.spec());
        let mut connection = spec(engine.clone());
        connection.options = BTreeMap::from([
            (mode_key.to_ascii_uppercase(), "previous".into()),
            (ca_key.to_ascii_uppercase(), "old.pem".into()),
        ]);
        if let Some((extra_key, extra_val)) = extra {
            connection.options.insert(extra_key.into(), extra_val.into());
        }
        let supports_hostname = engine == culprit_portable_roster::engine_ids::MSSQL;
        {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity {
                mode: Some(mode.to_ascii_lowercase()),
                ca_certificate: Some(" reviewed-ca.pem ".into()),
                trust_server_certificate: false,
                certificate_hostname: supports_hostname.then(|| " db.example.com ".into()),
            }
            .apply_in(&mut connection, owner)
        }
        .unwrap();
        let mut expected = BTreeMap::from([(mode_key.into(), mode.into()), (ca_key.into(), "reviewed-ca.pem".into())]);
        if let Some((extra_key, extra_val)) = extra {
            expected.insert(extra_key.into(), extra_val.into());
        }
        if supports_hostname {
            expected.insert("hostNameInCertificate".into(), "db.example.com".into());
        }
        assert_eq!(connection.options, expected, "{engine:?}");
        if supports_hostname {
            {
                let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
                ConnectionSecurity {
                    mode: Some(mode.into()),
                    trust_server_certificate: true,
                    certificate_hostname: Some("db.example.com".into()),
                    ..Default::default()
                }
                .apply_in(&mut connection, owner)
            }
            .unwrap();
            expected.remove(ca_key);
            expected.insert("trustServerCertificate".into(), "true".into());
            assert_eq!(connection.options, expected, "{engine:?}");
        }
    }
}

#[test]
fn present_empty_security_clears_explicit_options_for_each_descriptor() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let Some(facts) = fixture_owner.spec().connection_security() else { continue };
        let extra = sample_declared_non_security_option(fixture_owner.spec());
        let mut connection = spec(engine.clone());
        for alias in facts
            .mode_aliases
            .iter()
            .chain(&facts.ca_aliases)
            .chain(facts.hostname_option.iter())
            .chain(facts.trust_certificate_option.iter())
        {
            connection.options.insert(alias.to_ascii_uppercase(), "previous".into());
        }
        let mut expected = BTreeMap::new();
        if let Some((extra_key, extra_val)) = extra {
            connection.options.insert(extra_key.into(), extra_val.into());
            expected.insert(extra_key.into(), extra_val.into());
        }
        {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity::default().apply_in(&mut connection, owner)
        }
        .unwrap();

        assert_eq!(connection.options, expected, "{engine:?}");
        let security = crate::test_support::connection(&roster, &connection).connection_security().unwrap().unwrap();
        assert_eq!(security.settings, ConnectionSecurity::default(), "{engine:?}");
        assert_eq!(security.effective_mode, facts.default_mode, "{engine:?}");
    }
}

#[test]
fn certificate_options_are_refused_in_every_mode_without_them() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut checked_modes = 0;
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let Some(facts) = fixture_owner.spec().connection_security() else { continue };
        let extra = sample_declared_non_security_option(fixture_owner.spec());
        for mode in facts.modes.iter().filter(|mode| !mode.certificate_options) {
            checked_modes += 1;
            let mut connection = spec(engine.clone());
            connection.options = BTreeMap::from([
                (facts.mode_option.clone(), facts.default_mode.clone()),
                (facts.ca_option.clone(), "old-ca.pem".into()),
            ]);
            if let Some((extra_key, extra_val)) = extra {
                connection.options.insert(extra_key.into(), extra_val.into());
            }
            let before = connection.options.clone();
            for (field, mut settings) in [
                (
                    "CA path",
                    ConnectionSecurity { ca_certificate: Some("reviewed-ca.pem".into()), ..Default::default() },
                ),
                (
                    "certificate hostname",
                    ConnectionSecurity {
                        certificate_hostname: Some("certificate.example".into()),
                        ..Default::default()
                    },
                ),
                ("trust override", ConnectionSecurity { trust_server_certificate: true, ..Default::default() }),
            ] {
                settings.mode = Some(mode.value.clone());
                let context = format!("{engine:?}, {}, {field}", mode.value);
                let error = {
                    let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
                    settings.apply_in(&mut connection, owner)
                }
                .expect_err(&context);
                let mut expected = Error::invalid(t!("core.connection_security.unsupported_certificate_options"));
                if field == "CA path" {
                    expected = expected.with_hint(format!(
                        "Remove {}, or choose a TLS mode that uses a CA certificate.",
                        facts.ca_option
                    ));
                }
                assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap(), "{context}");
                assert_eq!(connection.options, before, "{context}");
            }
        }
    }
    assert!(checked_modes > 0);
}

#[test]
fn explicit_settings_replace_all_aliases_and_preserve_unrelated_options() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = spec(culprit_portable_roster::engine_ids::MYSQL);
    connection.options.extend([
        ("sslmode".into(), "VERIFY_IDENTITY".into()),
        ("SSL-Mode".into(), "REQUIRED".into()),
        ("sslrootcert".into(), "old.pem".into()),
        ("region".into(), "eu-west-1".into()),
    ]);
    let conflict = crate::test_support::connection(&roster, &connection)
        .connection_security()
        .expect_err("conflicting mode spellings must return a typed conflict");
    assert_eq!(conflict.code, culprit_model::error::ErrorCode::InvalidInput);
    let conflict_text = serde_json::to_string(&conflict).unwrap();
    assert!(conflict_text.contains("ssl-mode"), "conflict error must name ssl-mode: {conflict_text}");
    assert!(!conflict_text.contains("VERIFY_IDENTITY"), "conflict error must not leak value: {conflict_text}");
    assert!(!conflict_text.contains("REQUIRED"), "conflict error must not leak value: {conflict_text}");
    {
        let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
        ConnectionSecurity { mode: Some("disable".into()), ..Default::default() }.apply_in(&mut connection, owner)
    }
    .unwrap();
    assert_eq!(connection.option("ssl-mode"), Some("DISABLED"));
    assert_eq!(connection.options.len(), 2);
    assert_eq!(connection.option("region"), Some("eu-west-1"));
    assert_eq!(
        crate::test_support::connection(&roster, &connection)
            .connection_security()
            .unwrap()
            .unwrap()
            .settings
            .mode
            .as_deref(),
        Some("DISABLED")
    );
    {
        let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
        ConnectionSecurity::default().apply_in(&mut connection, owner)
    }
    .unwrap();
    assert_eq!(connection.options.len(), 1);
    assert_eq!(
        crate::test_support::connection(&roster, &connection).connection_security().unwrap().unwrap().effective_mode,
        "VERIFY_IDENTITY"
    );

    // Same value under two spellings is not a conflict.
    let mut agreeing = spec(culprit_portable_roster::engine_ids::MYSQL);
    agreeing.options.extend([
        ("sslmode".into(), "VERIFY_IDENTITY".into()),
        ("SSL-Mode".into(), "verify-identity".into()),
        ("sslrootcert".into(), "/test/ca.pem".into()),
        ("ssl-ca".into(), "/test/ca.pem".into()),
    ]);
    let described = crate::test_support::connection(&roster, &agreeing).connection_security().unwrap().unwrap();
    assert_eq!(described.settings.mode.as_deref(), Some("VERIFY_IDENTITY"));
    assert_eq!(described.settings.ca_certificate.as_deref(), Some("/test/ca.pem"));
    let reviewed =
        super::ConnectionReview::from_preview_in(crate::test_support::connection(&roster, &agreeing), true, false)
            .unwrap();
    assert_eq!(
        reviewed.tls_mode,
        super::ReviewedTlsMode::Explicit {
            id: "VERIFY_IDENTITY".into(),
            label_key: "ui.connection_security.mode.verify_identity".into(),
        }
    );
    assert_eq!(reviewed.ca_certificate.as_deref(), Some("/test/ca.pem"));
}

#[test]
fn token_authentication_refuses_a_downgrade_before_mutating_options() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
    ] {
        let mut connection = spec(engine.clone());
        connection.auth = AuthKind::ENTRA;
        let original = connection.options.clone();
        let facts = crate::test_support::engine(&roster, &engine).spec().connection_security().unwrap();
        let insecure = facts.modes.iter().find(|mode| mode.allows_plaintext).unwrap();
        let error = {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity { mode: Some(insecure.value.clone()), ..Default::default() }
                .apply_in(&mut connection, owner)
        }
        .unwrap_err();
        assert!(error.message.contains("requires encryption"));
        assert_eq!(connection.options, original);
        connection.host = "localhost".into();
        assert_eq!(
            crate::test_support::connection(&roster, &connection).connection_security().unwrap().unwrap().default_mode,
            facts.default_mode
        );
    }
}

#[test]
fn strict_sql_server_cannot_skip_certificate_verification() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = spec(culprit_portable_roster::engine_ids::MSSQL);
    assert!(
        {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity { mode: Some("strict".into()), trust_server_certificate: true, ..Default::default() }
                .apply_in(&mut connection, owner)
        }
        .is_err()
    );
    {
        let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
        ConnectionSecurity {
            mode: Some("true".into()),
            trust_server_certificate: true,
            certificate_hostname: Some("db.internal".into()),
            ..Default::default()
        }
        .apply_in(&mut connection, owner)
    }
    .unwrap();
    assert_eq!(connection.option("trustServerCertificate"), Some("true"));
    assert_eq!(
        crate::test_support::connection(&roster, &connection)
            .connection_security()
            .unwrap()
            .unwrap()
            .settings
            .certificate_hostname
            .as_deref(),
        Some("db.internal")
    );
}

#[test]
fn unrecognized_saved_modes_remain_visible_and_can_be_repaired() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = spec(culprit_portable_roster::engine_ids::POSTGRES);
    connection.options.insert("sslmode".into(), "unsupported".into());
    assert_eq!(
        crate::test_support::connection(&roster, &connection)
            .connection_security()
            .unwrap()
            .unwrap()
            .settings
            .mode
            .as_deref(),
        Some("unsupported")
    );
    assert!(
        {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity { mode: Some("unsupported".into()), ..Default::default() }
                .apply_in(&mut connection, owner)
        }
        .is_err()
    );
    {
        let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
        ConnectionSecurity::default().apply_in(&mut connection, owner)
    }
    .unwrap();
    assert_eq!(
        crate::test_support::connection(&roster, &connection).connection_security().unwrap().unwrap().effective_mode,
        "verify-full"
    );
}

#[test]
fn file_connections_refuse_network_security_settings() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = spec(culprit_portable_roster::engine_ids::SQLITE);
    assert!(
        {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity::default().apply_in(&mut connection, owner)
        }
        .is_ok()
    );
    assert!(
        {
            let owner = crate::test_support::engine(&roster, &connection.engine.clone().unwrap());
            ConnectionSecurity { mode: Some("disabled".into()), ..Default::default() }.apply_in(&mut connection, owner)
        }
        .is_err()
    );
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn imported_trust_flags_use_the_same_boolean_semantics_as_the_driver() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = spec(culprit_portable_roster::engine_ids::MSSQL);
    for value in ["true", "YES", "1", "on"] {
        connection.options.insert("trustServerCertificate".into(), value.into());
        let admitted = crate::test_support::connection(&roster, &connection);
        assert!(admitted.connection_security().unwrap().unwrap().settings.trust_server_certificate, "{value}");
        assert!(admitted.validate_security().is_ok(), "{value}");
        assert_eq!(
            culprit_protocol::connection::resolve_flag_option(&connection, &["trustServerCertificate"]).unwrap(),
            Some(true),
            "{value}"
        );
        assert_eq!(
            super::ConnectionReview::from_preview_in(admitted, false, false).unwrap().trust_server_certificate,
            Some(true),
            "{value}"
        );
    }
    for value in ["false", "no", "0", "off"] {
        connection.options.insert("trustServerCertificate".into(), value.into());
        let admitted = crate::test_support::connection(&roster, &connection);
        assert!(!admitted.connection_security().unwrap().unwrap().settings.trust_server_certificate, "{value}");
        assert!(admitted.validate_security().is_ok(), "{value}");
        assert_eq!(
            culprit_protocol::connection::resolve_flag_option(&connection, &["trustServerCertificate"]).unwrap(),
            Some(false),
            "{value}"
        );
        assert_eq!(
            super::ConnectionReview::from_preview_in(admitted, false, false).unwrap().trust_server_certificate,
            Some(false),
            "{value}"
        );
    }
    for value in ["mandatory", "strict", "unsupported", ""] {
        connection.options.insert("trustServerCertificate".into(), value.into());
        let admitted = crate::test_support::connection(&roster, &connection);
        assert_eq!(
            admitted.connection_security().unwrap_err().code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{value}"
        );
        assert_eq!(
            admitted.validate_security().unwrap_err().code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{value}"
        );
        assert_eq!(
            culprit_protocol::connection::resolve_flag_option(&connection, &["trustServerCertificate"])
                .unwrap_err()
                .code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{value}"
        );
        assert_eq!(
            super::ConnectionReview::from_preview_in(admitted, false, false).unwrap_err().code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{value}"
        );
    }

    // Encrypt keeps its own declared mode vocabulary (mandatory/strict/optional are mode values, not booleans).
    connection.options.remove("trustServerCertificate");
    for (raw, canonical) in [
        ("mandatory", "true"),
        ("strict", "strict"),
        ("optional", "false"),
        ("true", "true"),
        ("false", "false"),
        ("yes", "true"),
        ("no", "false"),
        ("1", "true"),
        ("0", "false"),
    ] {
        connection.options.insert("encrypt".into(), raw.into());
        let admitted = crate::test_support::connection(&roster, &connection);
        assert_eq!(admitted.connection_security().unwrap().unwrap().effective_mode, canonical, "encrypt={raw}");
        assert!(admitted.validate_security().is_ok(), "encrypt={raw}");
        let review = super::ConnectionReview::from_preview_in(admitted, true, false).unwrap();
        assert!(
            matches!(&review.tls_mode, super::ReviewedTlsMode::Explicit { id, .. } if id == canonical),
            "encrypt={raw}: {:?}",
            review.tls_mode
        );
    }
}

#[test]
fn structured_ca_settings_are_refused_only_in_modes_that_ignore_the_file() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let Some(security) = fixture_owner.spec().connection_security() else { continue };
        for mode in &security.modes {
            let mut spec =
                ConnectionSpec { engine: Some(engine.clone()), host: "db.example".into(), ..Default::default() };
            let settings = crate::ConnectionSecurity {
                mode: Some(mode.value.clone()),
                ca_certificate: Some("fixture-ca.pem".into()),
                ..Default::default()
            };
            let owner = culprit_portable_roster::builtin_roster().require(&engine).unwrap();
            let applied = settings.apply_in(&mut spec, owner);
            if mode.uses_ca {
                applied.unwrap();
                assert_eq!(spec.option(&security.ca_option), Some("fixture-ca.pem"));
            } else {
                let error = applied.unwrap_err();
                assert_eq!(
                    error.message,
                    culprit_model::t!("core.connection_security.unsupported_certificate_options")
                );
                assert!(spec.options.is_empty());
            }
        }
    }
}

#[test]
fn profile_declares_chain_verification_for_every_tls_mode() {
    let roster = culprit_portable_roster::builtin_roster();
    let profiles: [(EngineId, &[(&str, bool)]); 6] = [
        (culprit_portable_roster::engine_ids::MSSQL, &[("false", false), ("true", false), ("strict", false)]),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            &[("disable", false), ("prefer", false), ("require", false), ("verify-ca", true), ("verify-full", false)],
        ),
        (
            culprit_portable_roster::engine_ids::YUGABYTE,
            &[("disable", false), ("prefer", false), ("require", false), ("verify-ca", true), ("verify-full", false)],
        ),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            &[
                ("DISABLED", false),
                ("PREFERRED", false),
                ("REQUIRED", false),
                ("VERIFY_CA", true),
                ("VERIFY_IDENTITY", false),
            ],
        ),
        (culprit_portable_roster::engine_ids::SQLITE, &[]),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, &[("verify-full", false), ("disable", false)]),
    ];
    assert_eq!(
        profiles.clone().map(|(engine, _)| engine).to_vec(),
        roster.engines().map(|owner| owner.id()).collect::<Vec<_>>()
    );
    for (engine, expected) in profiles {
        let security = crate::test_support::engine(&roster, &engine).spec().connection_security();
        assert_eq!(security.is_none(), expected.is_empty(), "{engine:?}");
        if let Some(security) = security {
            let actual: Vec<_> =
                security.modes.iter().map(|mode| (mode.value.as_str(), mode.verifies_chain())).collect();
            assert_eq!(actual, expected, "{engine:?}");
        }
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn admitted_tls_validation_preserves_saved_result() {
    let mut expected = std::iter::repeat_n(r#"Object {"Ok": Null}"#, 12);
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        for auth in [culprit_model::AuthKind::PASSWORD, culprit_model::AuthKind::ENTRA] {
            let route = ConnectionSpec { auth, ..spec(owner.id()) };
            let admitted = crate::test_support::connection(&roster, &route);
            let scoped = admitted.validate_security();
            assert_eq!(format!("{:?}", serde_json::to_value(scoped).unwrap()), expected.next().unwrap());
        }
    }
    assert!(expected.next().is_none());
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn token_authentication_refuses_explicit_downgraded_raw_routes() {
    let roster = culprit_portable_roster::builtin_roster();
    let custom = AuthKind::parse("custom-idp").unwrap();
    for owner in roster.engines() {
        let Some(security) = owner.spec().connection_security() else { continue };
        for auth in [AuthKind::ENTRA, AuthKind::AWS_IAM, custom.clone()] {
            // Absent mode defaults to full verification even on localhost.
            for host in ["db.example", "localhost"] {
                let mut absent = spec(owner.id());
                absent.auth = auth.clone();
                absent.host = host.into();
                let admitted = crate::test_support::connection(&roster, &absent);
                assert!(admitted.validate_security().is_ok(), "{:?} {auth:?} absent on {host}", owner.id());
                let info = admitted.connection_security().unwrap().unwrap();
                assert_eq!(info.effective_mode, security.default_mode, "{:?} {auth:?} on {host}", owner.id());
            }

            // Explicit verifying modes succeed; explicit non-verifying modes are refused rather than upgraded.
            for mode in &security.modes {
                let mut route = spec(owner.id());
                route.auth = auth.clone();
                route.options.insert(security.mode_option.clone(), mode.value.clone());
                let admitted = crate::test_support::connection(&roster, &route);
                if mode.verifies_identity {
                    assert!(admitted.validate_security().is_ok(), "{:?} {auth:?} {}", owner.id(), mode.value);
                } else {
                    let error = admitted.validate_security().expect_err(&format!(
                        "{:?} {auth:?} with {} must be refused rather than silently upgraded",
                        owner.id(),
                        mode.value
                    ));
                    assert_eq!(
                        error.code,
                        culprit_model::error::ErrorCode::InvalidInput,
                        "{:?} {auth:?} {}",
                        owner.id(),
                        mode.value
                    );
                    assert_eq!(
                        error.message,
                        t!("core.connection_security.verified_required"),
                        "{:?} {auth:?} {}",
                        owner.id(),
                        mode.value
                    );
                }
            }
        }
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn mysql_system_ca_and_conflicting_aliases_match_connector_in_validate_route() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let security = owner.spec().connection_security().unwrap();
    assert!(security.has_system_ca_selector());
    for selector in ["system", "SYSTEM", "System"] {
        assert!(security.is_system_ca(selector), "{selector}");
        let mut verified = spec(culprit_portable_roster::engine_ids::MYSQL);
        verified.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
        verified.options.insert("ssl-ca".into(), selector.into());
        assert!(crate::test_support::connection(&roster, &verified).validate_security().is_ok(), "{selector}");

        for mode in ["DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA"] {
            let mut weaker = spec(culprit_portable_roster::engine_ids::MYSQL);
            weaker.options.insert("ssl-mode".into(), mode.into());
            weaker.options.insert("ssl-ca".into(), selector.into());
            let error = crate::test_support::connection(&roster, &weaker)
                .validate_security()
                .expect_err(&format!("validate_route must refuse ssl-mode={mode}&ssl-ca={selector}"));
            assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput, "{mode} {selector}");
            assert_eq!(
                error.message,
                t!("core.connection_security.unsupported_certificate_options"),
                "{mode} {selector}"
            );
        }
    }

    for (first, second) in
        [(("sslrootcert", "/test/a.pem"), ("ssl-ca", "/test/b.pem")), (("ssl-ca", "system"), ("ssl_ca", "/test/b.pem"))]
    {
        let mut conflict = spec(culprit_portable_roster::engine_ids::MYSQL);
        conflict.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
        conflict.options.insert(first.0.into(), first.1.into());
        conflict.options.insert(second.0.into(), second.1.into());
        let error = crate::test_support::connection(&roster, &conflict)
            .validate_security()
            .expect_err(&format!("validate_route must refuse conflicting CA aliases {first:?} and {second:?}"));
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("core.connection_security.unsupported_certificate_options"));
    }

    let mut agreed = spec(culprit_portable_roster::engine_ids::MYSQL);
    agreed.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
    agreed.options.insert("sslrootcert".into(), "system".into());
    agreed.options.insert("ssl-ca".into(), "SYSTEM".into());
    assert!(crate::test_support::connection(&roster, &agreed).validate_security().is_ok());
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn option_map_conflicts_invalid_booleans_and_declared_aliases_are_refused_across_engines() {
    let roster = culprit_portable_roster::builtin_roster();

    // 1. Conflicting case-variant trustServerCertificate, invalid booleans, conflicting CA/hostname on MSSQL.
    for (label, entries) in [
        ("trust-case-conflict", vec![("TrustServerCertificate", "false"), ("trustServerCertificate", "true")]),
        ("trust-invalid", vec![("trustServerCertificate", "invalid")]),
        ("trust-unsupported", vec![("trustServerCertificate", "unsupported")]),
        ("trust-empty", vec![("trustServerCertificate", "")]),
        ("ca-case-conflict", vec![("TrustServerCertificateCA", "/a.pem"), ("trustServerCertificateCA", "/b.pem")]),
        (
            "hostname-case-conflict",
            vec![("HostNameInCertificate", "good.example"), ("hostNameInCertificate", "evil.example")],
        ),
    ] {
        let mut s = spec(culprit_portable_roster::engine_ids::MSSQL);
        s.options.insert("encrypt".into(), "true".into());
        for (k, v) in entries {
            s.options.insert(k.into(), v.into());
        }
        let err = crate::test_support::connection(&roster, &s)
            .validate_security()
            .expect_err(&format!("MSSQL validate_security must refuse {label}"));
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
    }

    // Agreeing case-variant trust/hostname/CA options on MSSQL succeed.
    let mut mssql_ok = spec(culprit_portable_roster::engine_ids::MSSQL);
    mssql_ok.options.insert("encrypt".into(), "true".into());
    mssql_ok.options.insert("TrustServerCertificate".into(), "false".into());
    mssql_ok.options.insert("trustServerCertificate".into(), "FALSE".into());
    mssql_ok.options.insert("HostNameInCertificate".into(), "db.example".into());
    mssql_ok.options.insert("hostNameInCertificate".into(), "DB.EXAMPLE".into());
    assert!(crate::test_support::connection(&roster, &mssql_ok).validate_security().is_ok());

    // 2. Declared mode and CA aliases on PostgreSQL, YugabyteDB, and ClickHouse: conflict refused, agreement accepted.
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        for (k1, k2) in [("sslmode", "ssl-mode"), ("sslmode", "ssl_mode"), ("ssl-mode", "ssl_mode")] {
            let mut conflict = spec(engine.clone());
            conflict.options.insert(k1.into(), "verify-full".into());
            conflict.options.insert(k2.into(), "disable".into());
            let err = crate::test_support::connection(&roster, &conflict)
                .validate_security()
                .expect_err(&format!("{engine} must refuse conflicting {k1}/{k2}"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} {k1}/{k2}");

            let mut agreed = spec(engine.clone());
            agreed.options.insert(k1.into(), "verify-full".into());
            agreed.options.insert(k2.into(), "VERIFY-FULL".into());
            assert!(
                crate::test_support::connection(&roster, &agreed).validate_security().is_ok(),
                "{engine} agreeing {k1}/{k2}"
            );
        }

        for (k1, k2) in [("sslrootcert", "sslca"), ("sslrootcert", "ssl-ca"), ("ssl-ca", "ssl_ca")] {
            let mut conflict = spec(engine.clone());
            conflict.options.insert("sslmode".into(), "verify-full".into());
            conflict.options.insert(k1.into(), "/test/a.pem".into());
            conflict.options.insert(k2.into(), "/test/b.pem".into());
            let err = crate::test_support::connection(&roster, &conflict)
                .validate_security()
                .expect_err(&format!("{engine} must refuse conflicting CA aliases {k1}/{k2}"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} CA {k1}/{k2}");

            let mut agreed = spec(engine.clone());
            agreed.options.insert("sslmode".into(), "verify-full".into());
            agreed.options.insert(k1.into(), "/test/a.pem".into());
            agreed.options.insert(k2.into(), "/test/a.pem".into());
            assert!(
                crate::test_support::connection(&roster, &agreed).validate_security().is_ok(),
                "{engine} agreeing CA {k1}/{k2}"
            );
        }
    }

    // 3. MySQL also covers sslca alongside sslrootcert/ssl-ca/ssl_ca.
    let mut mysql_conflict = spec(culprit_portable_roster::engine_ids::MYSQL);
    mysql_conflict.options.insert("ssl-mode".into(), "VERIFY_IDENTITY".into());
    mysql_conflict.options.insert("sslrootcert".into(), "/test/a.pem".into());
    mysql_conflict.options.insert("sslca".into(), "/test/b.pem".into());
    assert_eq!(
        crate::test_support::connection(&roster, &mysql_conflict).validate_security().unwrap_err().code,
        culprit_model::error::ErrorCode::InvalidInput
    );

    // 4. describe_connection_security and ConnectionReview::from_preview_in return typed conflicts on disagreeing aliases.
    let mut conflicting_pg = spec(culprit_portable_roster::engine_ids::POSTGRES);
    conflicting_pg.options.insert("sslmode".into(), "verify-full".into());
    conflicting_pg.options.insert("ssl-mode".into(), "disable".into());
    conflicting_pg.options.insert("sslrootcert".into(), "/test/a.pem".into());
    conflicting_pg.options.insert("sslca".into(), "/test/b.pem".into());
    let described_err = crate::test_support::connection(&roster, &conflicting_pg)
        .connection_security()
        .expect_err("conflicting mode aliases must return a typed conflict");
    assert_eq!(described_err.code, culprit_model::error::ErrorCode::InvalidInput);
    let described_json = serde_json::to_string(&described_err).unwrap();
    assert!(described_json.contains("sslmode"), "{described_json}");
    assert!(!described_json.contains("verify-full") && !described_json.contains("disable"), "{described_json}");

    let review_err = super::ConnectionReview::from_preview_in(
        crate::test_support::connection(&roster, &conflicting_pg),
        true,
        false,
    )
    .expect_err("conflicting mode aliases must return a typed conflict in ConnectionReview");
    assert_eq!(review_err.code, culprit_model::error::ErrorCode::InvalidInput);
    let review_json = serde_json::to_string(&review_err).unwrap();
    assert!(review_json.contains("sslmode"), "{review_json}");
    assert!(!review_json.contains("verify-full") && !review_json.contains("disable"), "{review_json}");

    // Conflicting CA aliases alone also fail both describe and review, naming the option and hiding values.
    let mut conflicting_ca = spec(culprit_portable_roster::engine_ids::POSTGRES);
    conflicting_ca.options.insert("sslmode".into(), "verify-full".into());
    conflicting_ca.options.insert("sslrootcert".into(), "/CANARY_CA_1.pem".into());
    conflicting_ca.options.insert("sslca".into(), "/CANARY_CA_2.pem".into());
    for err in [
        crate::test_support::connection(&roster, &conflicting_ca).connection_security().unwrap_err(),
        super::ConnectionReview::from_preview_in(
            crate::test_support::connection(&roster, &conflicting_ca),
            true,
            false,
        )
        .unwrap_err(),
    ] {
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(serialized.contains("sslrootcert"), "{serialized}");
        assert!(!serialized.contains("CANARY_CA_1") && !serialized.contains("CANARY_CA_2"), "{serialized}");
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn route_apply_uses_exact_declared_aliases_and_errors_name_option_without_leaking_values() {
    let roster = culprit_portable_roster::builtin_roster();

    // 1. apply_in clears exact ASCII case-insensitive declared spellings and preserves declared non-security options,
    // while refusing foreign-engine or separator-mangled undeclared keys without mutating options.
    let mut mssql = spec(culprit_portable_roster::engine_ids::MSSQL);
    mssql.options = BTreeMap::from([
        ("ENCRYPT".into(), "false".into()),
        ("TRUSTSERVERCERTIFICATECA".into(), "/old.pem".into()),
        ("applicationIntent".into(), "ReadOnly".into()),
    ]);
    let mssql_owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    ConnectionSecurity { mode: Some("true".into()), ..Default::default() }.apply_in(&mut mssql, mssql_owner).unwrap();
    assert_eq!(
        mssql.options,
        BTreeMap::from([("encrypt".into(), "true".into()), ("applicationIntent".into(), "ReadOnly".into())]),
    );

    let mut mssql_foreign = spec(culprit_portable_roster::engine_ids::MSSQL);
    mssql_foreign.options = BTreeMap::from([("sslrootcert".into(), "/CANARY_FOREIGN_PG.pem".into())]);
    let err = ConnectionSecurity { mode: Some("true".into()), ..Default::default() }
        .apply_in(&mut mssql_foreign, mssql_owner)
        .expect_err("MSSQL apply_in must refuse foreign PostgreSQL key sslrootcert");
    assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
    let err_json = serde_json::to_string(&err).unwrap();
    assert!(err_json.contains("sslrootcert") && !err_json.contains("CANARY_FOREIGN_PG"), "{err_json}");

    let mut pg = spec(culprit_portable_roster::engine_ids::POSTGRES);
    pg.options = BTreeMap::from([
        ("SSL-MODE".into(), "disable".into()),
        ("SSL_CA".into(), "/old.pem".into()),
        ("region".into(), "eu-west-1".into()),
    ]);
    let pg_owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
    ConnectionSecurity { mode: Some("verify-full".into()), ..Default::default() }.apply_in(&mut pg, pg_owner).unwrap();
    assert_eq!(
        pg.options,
        BTreeMap::from([("sslmode".into(), "verify-full".into()), ("region".into(), "eu-west-1".into())]),
    );

    for (bad_key, canary) in [("ssl--mode", "CANARY_MANGLED"), ("trustServerCertificateCA", "CANARY_FOREIGN_MS")] {
        let mut pg_bad = spec(culprit_portable_roster::engine_ids::POSTGRES);
        pg_bad.options = BTreeMap::from([(bad_key.into(), canary.into())]);
        let err = ConnectionSecurity { mode: Some("verify-full".into()), ..Default::default() }
            .apply_in(&mut pg_bad, pg_owner)
            .expect_err(&format!("PostgreSQL apply_in must refuse undeclared `{bad_key}`"));
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
        let err_json = serde_json::to_string(&err).unwrap();
        assert!(err_json.contains(bad_key) && !err_json.contains(canary), "{err_json}");
    }

    // 2. validate_security errors across all five network engines name the option and never echo option values.
    for (engine, options, expected_option, canaries) in [
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            vec![("sslrootcert", "/CANARY_PG_A.pem"), ("ssl-ca", "/CANARY_PG_B.pem")],
            "sslrootcert",
            &["CANARY_PG_A", "CANARY_PG_B"][..],
        ),
        (
            culprit_portable_roster::engine_ids::YUGABYTE,
            vec![("sslrootcert", "/CANARY_YB_A.pem"), ("ssl_ca", "/CANARY_YB_B.pem")],
            "sslrootcert",
            &["CANARY_YB_A", "CANARY_YB_B"][..],
        ),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            vec![("ssl-ca", "/CANARY_MY_A.pem"), ("sslca", "/CANARY_MY_B.pem")],
            "ssl-ca",
            &["CANARY_MY_A", "CANARY_MY_B"][..],
        ),
        (
            culprit_portable_roster::engine_ids::CLICKHOUSE,
            vec![("sslrootcert", "/CANARY_CH_A.pem"), ("ssl-ca", "/CANARY_CH_B.pem")],
            "sslrootcert",
            &["CANARY_CH_A", "CANARY_CH_B"][..],
        ),
        (
            culprit_portable_roster::engine_ids::MSSQL,
            vec![("TrustServerCertificateCA", "/CANARY_MS_A.pem"), ("trustServerCertificateCA", "/CANARY_MS_B.pem")],
            "trustServerCertificateCA",
            &["CANARY_MS_A", "CANARY_MS_B"][..],
        ),
        (
            culprit_portable_roster::engine_ids::MSSQL,
            vec![("TrustServerCertificate", "CANARY_BAD_BOOL")],
            "trustServerCertificate",
            &["CANARY_BAD_BOOL"][..],
        ),
        (
            culprit_portable_roster::engine_ids::MSSQL,
            vec![("HostNameInCertificate", "CANARY_HOST_A"), ("hostNameInCertificate", "CANARY_HOST_B")],
            "hostNameInCertificate",
            &["CANARY_HOST_A", "CANARY_HOST_B"][..],
        ),
    ] {
        let mut s = spec(engine.clone());
        for (k, v) in options {
            s.options.insert(k.into(), v.into());
        }
        let err = crate::test_support::connection(&roster, &s)
            .validate_security()
            .expect_err(&format!("{engine} must refuse conflicting/invalid option `{expected_option}`"));
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} {expected_option}");
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(
            serialized.contains(expected_option),
            "{engine}: error must name `{expected_option}`, got: {serialized}"
        );
        for canary in canaries {
            assert!(!serialized.contains(canary), "{engine}: error must never echo `{canary}`, got: {serialized}");
        }
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn option_map_refuses_undeclared_foreign_and_ignored_driver_keys_across_all_engines() {
    let roster = culprit_portable_roster::builtin_roster();

    // Structured option maps have NO ignored class: foreign security spellings, unhonoured security keys,
    // and even pasted-string-ignored driver keys are refused naming the key and never the value.
    for (engine, key, canary) in [
        (culprit_portable_roster::engine_ids::MSSQL, "sslrootcert", "CANARY_MS_FOREIGN_CA"),
        (culprit_portable_roster::engine_ids::MSSQL, "ColumnEncryptionSetting", "CANARY_MS_CE"),
        (culprit_portable_roster::engine_ids::MSSQL, "MultipleActiveResultSets", "CANARY_MS_MARS"),
        (culprit_portable_roster::engine_ids::POSTGRES, "trustServerCertificateCA", "CANARY_PG_FOREIGN_CA"),
        (culprit_portable_roster::engine_ids::POSTGRES, "sslcert", "CANARY_PG_CERT"),
        (culprit_portable_roster::engine_ids::POSTGRES, "channel_binding", "CANARY_PG_CB"),
        (culprit_portable_roster::engine_ids::POSTGRES, "application_name", "CANARY_PG_APP"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "trustServerCertificate", "CANARY_YB_FOREIGN_TSC"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "culprit_aggregate_freshness", "CANARY_YB_PG_OPT"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "connect_timeout", "CANARY_YB_TIMEOUT"),
        (culprit_portable_roster::engine_ids::MYSQL, "encrypt", "CANARY_MY_FOREIGN_ENC"),
        (culprit_portable_roster::engine_ids::MYSQL, "useSSL", "CANARY_MY_USESSL"),
        (culprit_portable_roster::engine_ids::MYSQL, "connectTimeout", "CANARY_MY_TIMEOUT"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "trustServerCertificateCA", "CANARY_CH_FOREIGN_CA"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "sslcert", "CANARY_CH_CERT"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "region", "CANARY_CH_REGION"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "connect_timeout", "CANARY_CH_TIMEOUT"),
        (culprit_portable_roster::engine_ids::SQLITE, "sslmode", "CANARY_SQLITE_TLS"),
    ] {
        let mut s = spec(engine.clone());
        s.options.insert(key.into(), canary.into());
        let admitted = crate::test_support::connection(&roster, &s);

        for (surface, err) in [
            (
                "validate_security",
                admitted.validate_security().expect_err(&format!("{engine} validate_security {key}")),
            ),
            (
                "connection_security",
                admitted.connection_security().expect_err(&format!("{engine} connection_security {key}")),
            ),
            (
                "ConnectionReview",
                super::ConnectionReview::from_preview_in(admitted, false, false)
                    .expect_err(&format!("{engine} ConnectionReview {key}")),
            ),
        ] {
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} {surface} {key}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(serialized.contains(key), "{engine} {surface}: error must name `{key}`: {serialized}");
            assert!(!serialized.contains(canary), "{engine} {surface}: error must never echo `{canary}`: {serialized}");
        }

        let mut mutable = s.copy_with_credentials();
        let owner = crate::test_support::engine(&roster, &engine);
        let apply_err = ConnectionSecurity::default()
            .apply_in(&mut mutable, owner)
            .expect_err(&format!("{engine} apply_in must refuse undeclared `{key}`"));
        assert_eq!(apply_err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} apply_in {key}");
        let serialized = serde_json::to_string(&apply_err).unwrap();
        assert!(serialized.contains(key), "{engine} apply_in: error must name `{key}`: {serialized}");
        assert!(!serialized.contains(canary), "{engine} apply_in: error must never echo `{canary}`: {serialized}");
        assert_eq!(mutable.options, s.options, "{engine} apply_in must not mutate options on refusal");
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn describe_and_review_enforce_strict_booleans_raw_modes_and_refuse_empty_options() {
    let roster = culprit_portable_roster::builtin_roster();

    // R43a-H5: single invalid boolean in describe_connection_security is a typed refusal (never Ok(false) or Ok(true)).
    for invalid in ["mandatory", "strict", "unsupported", "", "maybe", "2"] {
        let mut s = spec(culprit_portable_roster::engine_ids::MSSQL);
        s.options.insert("trustServerCertificate".into(), invalid.into());
        let admitted = crate::test_support::connection(&roster, &s);
        let desc_err = admitted
            .connection_security()
            .expect_err(&format!("connection_security must refuse invalid trustServerCertificate={invalid:?}"));
        assert_eq!(desc_err.code, culprit_model::error::ErrorCode::InvalidInput, "describe {invalid:?}");
        let val_err = admitted
            .validate_security()
            .expect_err(&format!("validate_security must refuse invalid trustServerCertificate={invalid:?}"));
        assert_eq!(val_err.code, culprit_model::error::ErrorCode::InvalidInput, "validate {invalid:?}");
        let rev_err = super::ConnectionReview::from_preview_in(admitted, false, false)
            .expect_err(&format!("ConnectionReview must refuse invalid trustServerCertificate={invalid:?}"));
        assert_eq!(rev_err.code, culprit_model::error::ErrorCode::InvalidInput, "review {invalid:?}");
    }

    // R43a-H6: ConnectionReview uses raw_mode so weaker raw aliases never display as Default/non-weaker,
    // agreeing raw aliases never conflict, and unrecognized modes are refused.
    let mut mysql_raw_weaker = spec(culprit_portable_roster::engine_ids::MYSQL);
    mysql_raw_weaker.options.insert("ssl-mode".into(), "require".into());
    let review = super::ConnectionReview::from_preview_in(
        crate::test_support::connection(&roster, &mysql_raw_weaker),
        true,
        false,
    )
    .expect("MySQL raw alias `require` must resolve in ConnectionReview");
    assert!(review.weaker_than_default, "MySQL ssl-mode=require is weaker than VERIFY_IDENTITY");
    assert!(
        matches!(&review.tls_mode, super::ReviewedTlsMode::Explicit { id, .. } if id == "REQUIRED"),
        "{:?}",
        review.tls_mode
    );

    for raw_off in ["0", "no"] {
        let mut mssql_raw_off = spec(culprit_portable_roster::engine_ids::MSSQL);
        mssql_raw_off.options.insert("encrypt".into(), raw_off.into());
        let review = super::ConnectionReview::from_preview_in(
            crate::test_support::connection(&roster, &mssql_raw_off),
            true,
            false,
        )
        .expect("MSSQL raw alias must resolve in ConnectionReview");
        assert!(review.weaker_than_default, "MSSQL encrypt={raw_off} is weaker than true");
        assert!(
            matches!(&review.tls_mode, super::ReviewedTlsMode::Explicit { id, .. } if id == "false"),
            "{:?}",
            review.tls_mode
        );
    }

    // Agreeing raw spellings are NOT a conflict in ConnectionReview.
    let mut mssql_agreeing = spec(culprit_portable_roster::engine_ids::MSSQL);
    mssql_agreeing.options.insert("encrypt".into(), "0".into());
    mssql_agreeing.options.insert("Encrypt".into(), "false".into());
    let review = super::ConnectionReview::from_preview_in(
        crate::test_support::connection(&roster, &mssql_agreeing),
        true,
        false,
    )
    .expect("MSSQL agreeing raw aliases 0 and false must not conflict");
    assert!(review.weaker_than_default);

    let mut mysql_agreeing = spec(culprit_portable_roster::engine_ids::MYSQL);
    mysql_agreeing.options.insert("ssl-mode".into(), "require".into());
    mysql_agreeing.options.insert("sslmode".into(), "REQUIRED".into());
    let review = super::ConnectionReview::from_preview_in(
        crate::test_support::connection(&roster, &mysql_agreeing),
        true,
        false,
    )
    .expect("MySQL agreeing raw aliases require and REQUIRED must not conflict");
    assert!(review.weaker_than_default);

    // Single unrecognized mode is refused in ConnectionReview (never falls back to Default).
    let mut bogus_mode = spec(culprit_portable_roster::engine_ids::POSTGRES);
    bogus_mode.options.insert("sslmode".into(), "CANARY_BOGUS_MODE".into());
    let err =
        super::ConnectionReview::from_preview_in(crate::test_support::connection(&roster, &bogus_mode), false, false)
            .expect_err("unrecognized mode must be refused in ConnectionReview");
    assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput);
    assert!(!serde_json::to_string(&err).unwrap().contains("CANARY_BOGUS_MODE"));

    // R43a-M4 + R42b-H5: single empty, blank, and duplicate-empty mode/CA/hostname options are refused everywhere
    // (never silently falling back to default or Ok(None), and independent of BTreeMap key sort order).
    for (label, engine, entries) in [
        ("pg-empty-mode", culprit_portable_roster::engine_ids::POSTGRES, vec![("sslmode", "")]),
        ("pg-blank-mode", culprit_portable_roster::engine_ids::POSTGRES, vec![("sslmode", "   ")]),
        ("pg-dup-empty-mode", culprit_portable_roster::engine_ids::POSTGRES, vec![("sslmode", ""), ("ssl-mode", "")]),
        ("pg-empty-ca", culprit_portable_roster::engine_ids::POSTGRES, vec![("sslrootcert", "")]),
        ("pg-blank-ca", culprit_portable_roster::engine_ids::POSTGRES, vec![("sslrootcert", "   ")]),
        ("pg-dup-empty-ca", culprit_portable_roster::engine_ids::POSTGRES, vec![("sslrootcert", ""), ("sslca", "")]),
        ("mysql-empty-mode", culprit_portable_roster::engine_ids::MYSQL, vec![("ssl-mode", "")]),
        ("mysql-dup-empty-ca", culprit_portable_roster::engine_ids::MYSQL, vec![("ssl-ca", ""), ("ssl_ca", "")]),
        ("ch-empty-mode", culprit_portable_roster::engine_ids::CLICKHOUSE, vec![("sslmode", "   ")]),
        ("ch-dup-empty-ca", culprit_portable_roster::engine_ids::CLICKHOUSE, vec![("sslrootcert", ""), ("sslca", "")]),
        ("mssql-empty-mode", culprit_portable_roster::engine_ids::MSSQL, vec![("encrypt", "")]),
        ("mssql-empty-ca", culprit_portable_roster::engine_ids::MSSQL, vec![("trustServerCertificateCA", "")]),
        ("mssql-empty-hostname", culprit_portable_roster::engine_ids::MSSQL, vec![("hostNameInCertificate", "")]),
        (
            "mssql-blank-then-empty-hostname",
            culprit_portable_roster::engine_ids::MSSQL,
            vec![("HostNameInCertificate", "   "), ("hostNameInCertificate", "")],
        ),
        (
            "mssql-empty-then-blank-hostname",
            culprit_portable_roster::engine_ids::MSSQL,
            vec![("HostNameInCertificate", ""), ("hostNameInCertificate", "   ")],
        ),
    ] {
        let mut s = spec(engine);
        for (k, v) in entries {
            s.options.insert(k.into(), v.into());
        }
        let admitted = crate::test_support::connection(&roster, &s);
        assert_eq!(
            admitted.validate_security().expect_err(&format!("{label}: validate_security must refuse")).code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{label} validate_security"
        );
        assert_eq!(
            admitted.connection_security().expect_err(&format!("{label}: connection_security must refuse")).code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{label} connection_security"
        );
        assert_eq!(
            super::ConnectionReview::from_preview_in(admitted, false, false)
                .expect_err(&format!("{label}: ConnectionReview must refuse"))
                .code,
            culprit_model::error::ErrorCode::InvalidInput,
            "{label} ConnectionReview"
        );
    }

    // R42b-H6: foreign certificate-option guards fire both directly and through validate_security.
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        let owner = crate::test_support::engine(&roster, &engine);
        let security = owner.spec().connection_security().unwrap();
        let default_mode = security.raw_mode(&security.default_mode).unwrap();
        assert_eq!(
            culprit_protocol::connection::validate_certificate_options(&security, Some(default_mode), None, None, true)
                .expect_err(&format!("{engine}: direct trust_override guard must fire"))
                .code,
            culprit_model::error::ErrorCode::InvalidInput
        );
        assert_eq!(
            culprit_protocol::connection::validate_certificate_options(
                &security,
                Some(default_mode),
                None,
                Some("pinned.example"),
                false,
            )
            .expect_err(&format!("{engine}: direct hostname guard must fire"))
            .code,
            culprit_model::error::ErrorCode::InvalidInput
        );
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn auth_option_support_flags_duplicate_option_conflicts_safe_key_bounds_and_review_literals() {
    let roster = culprit_portable_roster::builtin_roster();

    // R43b-H9: auth_option gates AWS_IAM options strictly on aws_iam_token_supported (never refusal keys),
    // and accepts_entra_selector is enabled ONLY on engines that declare ADO.NET Authentication= (SQL Server).
    for (engine, expected_aws_auth_opt, expected_entra_auth_opt, expected_selector) in [
        (culprit_portable_roster::engine_ids::MSSQL, false, true, true),
        (culprit_portable_roster::engine_ids::POSTGRES, true, true, false),
        (culprit_portable_roster::engine_ids::MYSQL, true, true, false),
        (culprit_portable_roster::engine_ids::YUGABYTE, false, false, false),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, false, false, false),
        (culprit_portable_roster::engine_ids::SQLITE, false, false, false),
    ] {
        let profile = crate::test_support::engine(&roster, &engine).spec();
        assert_eq!(
            profile.auth_option(culprit_model::auth_kind::AWS_REGION_OPTION).is_some(),
            expected_aws_auth_opt,
            "{engine}: auth_option(region)"
        );
        assert_eq!(
            profile.auth_option("entra-tenant").is_some(),
            expected_entra_auth_opt,
            "{engine}: auth_option(entra-tenant)"
        );
        assert_eq!(
            profile.accepts_entra_selector("Authentication"),
            expected_selector,
            "{engine}: accepts_entra_selector"
        );
    }

    // R43b-H11: structured option maps refuse conflicting duplicate case/alias variants of honoured
    // auth and engine options, and refuse empty auth option values.
    for (label, engine, pairs, expected_key, canaries) in [
        (
            "pg-conflict-entra-tenant",
            culprit_portable_roster::engine_ids::POSTGRES,
            vec![("entra-tenant", "CANARY_CORP_TENANT"), ("ENTRA-TENANT", "CANARY_EVIL_TENANT")],
            "entra-tenant",
            vec!["CANARY_CORP_TENANT", "CANARY_EVIL_TENANT"],
        ),
        (
            "pg-conflict-region",
            culprit_portable_roster::engine_ids::POSTGRES,
            vec![("region", "us-east-1"), ("REGION", "eu-west-1")],
            "region",
            vec!["us-east-1", "eu-west-1"],
        ),
        (
            "mssql-conflict-intent",
            culprit_portable_roster::engine_ids::MSSQL,
            vec![("applicationIntent", "ReadOnly"), ("application intent", "ReadWrite")],
            "applicationIntent",
            vec!["ReadOnly", "ReadWrite"],
        ),
        (
            "ch-conflict-endpoints",
            culprit_portable_roster::engine_ids::CLICKHOUSE,
            vec![("culprit_endpoints", "CANARY_SITE_A"), ("culpritendpoints", "CANARY_SITE_B")],
            "culprit_endpoints",
            vec!["CANARY_SITE_A", "CANARY_SITE_B"],
        ),
        (
            "pg-empty-entra-tenant",
            culprit_portable_roster::engine_ids::POSTGRES,
            vec![("entra-tenant", "   ")],
            "entra-tenant",
            vec![],
        ),
    ] {
        let mut s = spec(engine.clone());
        for (k, v) in pairs {
            s.options.insert(k.into(), v.into());
        }
        let owner = crate::test_support::engine(&roster, &engine);
        let err = culprit_protocol::connection::validate_declared_options(owner.spec(), &s)
            .expect_err(&format!("{label}: validate_declared_options must refuse"));
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
        let serialized = serde_json::to_string(&err).unwrap();
        assert!(serialized.contains(expected_key), "{label}: must name `{expected_key}`: {serialized}");
        for canary in canaries {
            assert!(!serialized.contains(canary), "{label}: must not echo `{canary}`: {serialized}");
        }
    }

    // R43b-M5: unknown_option_error names only keys that are <= 64 printable ASCII identifier chars;
    // longer or non-identifier keys say "an option" without echoing caller text.
    let ok_64 = "a".repeat(64);
    let err_64 = culprit_protocol::connection::unknown_option_error(&ok_64);
    assert!(err_64.message.contains(&ok_64), "64-byte ASCII identifier must be named: {err_64}");
    let too_long_65 = "b".repeat(65);
    for (label, bad_key) in [
        ("65-bytes", too_long_65.as_str()),
        ("colon-secret", "password:CANARY_COLON"),
        ("ansi-escape", "bad\x1b[31mCANARY_ANSI"),
        ("newline", "bad\nCANARY_NL"),
        ("nul-byte", "bad\0CANARY_NUL"),
        ("empty", ""),
    ] {
        let err = culprit_protocol::connection::unknown_option_error(bad_key);
        assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
        assert!(
            err.message.to_ascii_lowercase().contains("an option"),
            "{label}: expected generic 'an option' wording, got: {}",
            err.message
        );
        if !bad_key.is_empty() {
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(!serialized.contains(bad_key), "{label}: must not echo unsafe key: {serialized}");
            assert!(!serialized.contains("CANARY"), "{label}: must not echo canary: {serialized}");
        }
    }

    // R43b-M7: review.rs must not hardcode engine option literals, and unknown_option exists in all 9 locales.
    let review_src = include_str!("review.rs");
    assert!(!review_src.contains("\"applicationIntent\""), "review.rs must not hardcode applicationIntent");
    assert!(!review_src.contains("\"region\""), "review.rs must not hardcode region");
    for (locale, json) in [
        ("de", include_str!("../../locales/core/de.json")),
        ("en", include_str!("../../locales/core/en.json")),
        ("es", include_str!("../../locales/core/es.json")),
        ("fr", include_str!("../../locales/core/fr.json")),
        ("ja", include_str!("../../locales/core/ja.json")),
        ("ko", include_str!("../../locales/core/ko.json")),
        ("pt-BR", include_str!("../../locales/core/pt-BR.json")),
        ("ru", include_str!("../../locales/core/ru.json")),
        ("zh-Hans", include_str!("../../locales/core/zh-Hans.json")),
    ] {
        assert!(
            json.contains("\"core.connection_security.unknown_option\""),
            "locale {locale} is missing core.connection_security.unknown_option"
        );
    }
}

#[test]
#[cfg(not(target_family = "wasm"))]
fn review_resolves_spaced_application_intent_alias_and_refuses_blank_connection_options() {
    let roster = culprit_portable_roster::builtin_roster();

    // R45a-M5: ConnectionReview resolves SQL Server's declared spaced alias "application intent" on structured specs.
    for (key, value) in [("application intent", "ReadOnly"), ("Application Intent", " ReadOnly ")] {
        let mut s = spec(culprit_portable_roster::engine_ids::MSSQL);
        s.options.insert(key.into(), value.into());
        let review =
            super::ConnectionReview::from_preview_in(crate::test_support::connection(&roster, &s), false, false)
                .expect("declared spaced application-intent alias must be accepted");
        assert_eq!(
            review.application_intent.as_deref(),
            Some("ReadOnly"),
            "ConnectionReview must resolve declared alias `{key}`"
        );
    }

    // R45a-M4: blank declared connection_options (including MSSQL region and applicationIntent) are refused.
    for (engine, key, blank) in [
        (culprit_portable_roster::engine_ids::MSSQL, "region", ""),
        (culprit_portable_roster::engine_ids::MSSQL, "region", "   "),
        (culprit_portable_roster::engine_ids::MSSQL, "applicationIntent", "   "),
        (culprit_portable_roster::engine_ids::MSSQL, "application intent", ""),
    ] {
        let mut s = spec(engine.clone());
        s.options.insert(key.into(), blank.into());
        let admitted = crate::test_support::connection(&roster, &s);
        let val_err = admitted.validate_security().expect_err(&format!("{engine} must refuse blank `{key}`"));
        assert_eq!(val_err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} {key}");
        let rev_err = super::ConnectionReview::from_preview_in(admitted, false, false)
            .expect_err(&format!("{engine} ConnectionReview must refuse blank `{key}`"));
        assert_eq!(rev_err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine} review {key}");
    }
}
