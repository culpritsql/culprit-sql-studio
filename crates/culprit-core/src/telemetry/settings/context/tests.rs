use super::*;
use crate::DatabaseProduct;

fn server(engine: Engine) -> ServerInfo {
    ServerInfo {
        engine,
        product: "unknown".into(),
        version: "unknown".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "selected-original".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: true,
        capabilities: vec![],
        missing: vec![],
    }
}
#[test]
fn native_formats_preserve_actual_products_versions_and_do_not_fill_unobserved_server_facts() {
    let roster = crate::builtin_roster();
    for (format, raw, engine, product, display) in [
        (
            NativeSettingsFormat::PostgresSettings,
            "180006",
            Engine::Postgres,
            DatabaseProduct::Postgres,
            "PostgreSQL 18.6",
        ),
        (NativeSettingsFormat::MysqlGlobalVariables, "8.4.6", Engine::Mysql, DatabaseProduct::Mysql, "MySQL 8.4.6"),
        (
            NativeSettingsFormat::MariaDbGlobalVariables,
            "11.8.9-MariaDB-ubu2404",
            Engine::Mysql,
            DatabaseProduct::Mariadb,
            "MariaDB 11.8.9",
        ),
        (
            NativeSettingsFormat::MariaDbGlobalVariables,
            "5.5.5-11.8.3-MariaDB",
            Engine::Mysql,
            DatabaseProduct::Mariadb,
            "MariaDB 11.8.3",
        ),
        (NativeSettingsFormat::MssqlSettings, "16", Engine::Mssql, DatabaseProduct::Mssql, "SQL Server 16.0"),
        (
            NativeSettingsFormat::AzureSqlManagedInstanceSettings,
            "12",
            Engine::Mssql,
            DatabaseProduct::Mssql,
            "Azure SQL Managed Instance",
        ),
    ] {
        let context = NativeSettingsContext { format, version: raw.into() };
        assert!(context.is_valid_for(engine));
        let mut original = server(engine);
        let owner = crate::test_support::engine(&roster, &engine);
        assert!(context.apply_server_metadata_in(&mut original, owner));
        let server_view = crate::ResolvedServer::open(&original, owner).unwrap();
        assert_eq!(
            server_view.product_descriptor().map(|product| product.id),
            Some(crate::model::wire_name(&product).as_str())
        );
        assert_eq!(original.product, display);
        assert_eq!(original.database, "selected-original");
        assert!(original.started_at.is_none() && original.edition.is_none() && original.platform.is_none());
        assert!(
            original.read_only_session,
            "native metadata does not replace collector session policy or prove a role"
        );
        let restored: NativeSettingsContext = serde_json::from_slice(&serde_json::to_vec(&context).unwrap()).unwrap();
        assert_eq!(context, restored);
    }
}
#[test]
fn unknown_mixed_unbounded_or_control_character_versions_do_not_choose_a_decoder() {
    let roster = crate::builtin_roster();
    for (format, raw) in [
        (NativeSettingsFormat::PostgresSettings, "18.6"),
        (NativeSettingsFormat::PostgresSettings, "0180006"),
        (NativeSettingsFormat::PostgresSettings, "0"),
        (NativeSettingsFormat::MysqlGlobalVariables, "8.4"),
        (NativeSettingsFormat::MysqlGlobalVariables, "8.4.6-MariaDB"),
        (NativeSettingsFormat::MysqlGlobalVariables, "8.4.6-mariadb"),
        (NativeSettingsFormat::MysqlGlobalVariables, "8.4.6\nsecret"),
        (NativeSettingsFormat::MysqlGlobalVariables, "8.4.6'"),
        (NativeSettingsFormat::MariaDbGlobalVariables, "11.8.9"),
        (NativeSettingsFormat::MariaDbGlobalVariables, "11.8.9-MariaDB-"),
        (NativeSettingsFormat::MariaDbGlobalVariables, "11.8.9-MariaDB x"),
        (NativeSettingsFormat::MssqlSettings, "12"),
        (NativeSettingsFormat::MssqlSettings, "16.0"),
        (NativeSettingsFormat::AzureSqlManagedInstanceSettings, "11"),
    ] {
        assert!(!NativeSettingsContext { format, version: raw.into() }.is_valid(), "{raw:?}");
    }
    assert!(
        !NativeSettingsContext { format: NativeSettingsFormat::MysqlGlobalVariables, version: "x".repeat(129) }
            .is_valid()
    );
    let context = NativeSettingsContext { format: NativeSettingsFormat::MysqlGlobalVariables, version: "8.4.6".into() };
    let mut wrong = server(Engine::Postgres);
    assert!(!{
        let owner = crate::test_support::engine(&roster, &wrong.engine);
        context.apply_server_metadata_in(&mut wrong, owner)
    });
    assert_eq!(wrong.product, "unknown");
    assert!(
        serde_json::from_value::<NativeSettingsContext>(serde_json::json!({"format":"unknown","version":"8.4.6"}))
            .is_err()
    );
}

#[test]
fn retained_settings_preserve_original_product() {
    let roster = crate::builtin_roster();
    for (format, owner, raw, expected, product, version, bad_raw) in [
        (
            NativeSettingsFormat::PostgresSettings,
            Engine::Postgres,
            "180006",
            DatabaseProduct::Postgres,
            "PostgreSQL 18.6",
            "18.6",
            "0180006",
        ),
        (
            NativeSettingsFormat::MysqlGlobalVariables,
            Engine::Mysql,
            "8.4.6-log",
            DatabaseProduct::Mysql,
            "MySQL 8.4.6",
            "8.4.6-log",
            "8.4.6-MariaDB",
        ),
        (
            NativeSettingsFormat::MariaDbGlobalVariables,
            Engine::Mysql,
            "5.5.5-11.8.3-MariaDB",
            DatabaseProduct::Mariadb,
            "MariaDB 11.8.3",
            "11.8.3-MariaDB",
            "11.8.3",
        ),
        (
            NativeSettingsFormat::MssqlSettings,
            Engine::Mssql,
            "16",
            DatabaseProduct::Mssql,
            "SQL Server 16.0",
            "16.0",
            "16.0",
        ),
        (
            NativeSettingsFormat::AzureSqlManagedInstanceSettings,
            Engine::Mssql,
            "12",
            DatabaseProduct::Mssql,
            "Azure SQL Managed Instance",
            "12.0",
            "11",
        ),
    ] {
        for engine in roster.engines().map(crate::ResolvedEngine::id) {
            // Deliberately start with unrelated branding and recorded metadata.
            let mut original = server(engine);
            original.product = "Unrelated Product 1".into();
            original.version = "prior".into();
            original.edition = Some("recorded edition".into());
            original.started_at = Some("2026-01-02T03:04:05Z".into());
            let mut before = serde_json::to_value(&original).unwrap();
            let invalid = NativeSettingsContext { format, version: bad_raw.into() };
            assert!(
                !{
                    let owner = crate::test_support::engine(&roster, &original.engine);
                    invalid.apply_server_metadata_in(&mut original, owner)
                },
                "{format:?} {engine:?}"
            );
            assert_eq!(serde_json::to_value(&original).unwrap(), before);
            let valid = NativeSettingsContext { format, version: raw.into() };
            assert_eq!(
                {
                    let owner = crate::test_support::engine(&roster, &original.engine);
                    valid.apply_server_metadata_in(&mut original, owner)
                },
                engine == owner,
                "{format:?} {engine:?}"
            );
            if engine == owner {
                let admitted = crate::test_support::engine(&roster, &engine);
                let server_view = crate::ResolvedServer::open(&original, admitted).unwrap();
                assert_eq!(
                    server_view.product_descriptor().map(|product| product.id),
                    Some(crate::model::wire_name(&expected).as_str())
                );
                before["product"] = product.into();
                before["version"] = version.into();
            }
            assert_eq!(serde_json::to_value(&original).unwrap(), before, "{format:?} {engine:?}");
        }
    }
}
