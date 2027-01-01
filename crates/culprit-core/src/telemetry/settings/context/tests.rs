use super::{EngineId, NativeSettingsContext, NativeSettingsFormat, ServerInfo};
use culprit_check_kit::own_settings::OwnSettings;
use culprit_model::DatabaseProduct;
use culprit_mssql::catalog::settings::MssqlSettingsFormat;
use culprit_mysql_knowledge::settings::MysqlSettingsFormat;
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsFormat;

fn server(engine: EngineId) -> ServerInfo {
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
    let roster = culprit_portable_roster::builtin_roster();
    for (format, raw, engine, product, display) in [
        (
            NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings),
            "180006",
            culprit_portable_roster::engine_ids::POSTGRES,
            DatabaseProduct::from_static("postgres"),
            "PostgreSQL 18.6",
        ),
        (
            NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables),
            "8.4.6",
            culprit_portable_roster::engine_ids::MYSQL,
            DatabaseProduct::from_static("mysql"),
            "MySQL 8.4.6",
        ),
        (
            NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables),
            "11.8.9-MariaDB-ubu2404",
            culprit_portable_roster::engine_ids::MYSQL,
            DatabaseProduct::from_static("mariadb"),
            "MariaDB 11.8.9",
        ),
        (
            NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables),
            "5.5.5-11.8.3-MariaDB",
            culprit_portable_roster::engine_ids::MYSQL,
            DatabaseProduct::from_static("mariadb"),
            "MariaDB 11.8.3",
        ),
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server),
            "16",
            culprit_portable_roster::engine_ids::MSSQL,
            DatabaseProduct::from_static("mssql"),
            "SQL Server 16.0",
        ),
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::ManagedInstance),
            "12",
            culprit_portable_roster::engine_ids::MSSQL,
            DatabaseProduct::from_static("mssql"),
            "Azure SQL Managed Instance",
        ),
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::AzureSqlDatabase),
            "12",
            culprit_portable_roster::engine_ids::MSSQL,
            DatabaseProduct::from_static("mssql"),
            "Azure SQL Database",
        ),
    ] {
        let context = NativeSettingsContext { format, version: raw.into() };
        assert!(context.is_valid_for(engine.clone()));
        let mut original = server(engine.clone());
        let owner = crate::test_support::engine(&roster, &engine);
        assert!(context.apply_server_metadata_in(&mut original, owner));
        let server_view = culprit_model::ResolvedServer::open(&original, owner).unwrap();
        assert_eq!(
            server_view.product_descriptor().map(|product| product.id),
            Some(culprit_model::wire_name(&product).as_str())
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
    let roster = culprit_portable_roster::builtin_roster();
    for (format, raw) in [
        (NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings), "18.6"),
        (NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings), "0180006"),
        (NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings), "0"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "8.4"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "8.4.6-MariaDB"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "8.4.6-mariadb"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "8.4.6\nsecret"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "8.4.6'"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables), "11.8.9"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables), "11.8.9-MariaDB-"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables), "11.8.9-MariaDB x"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server), "12"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server), "16.0"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::ManagedInstance), "11"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::AzureSqlDatabase), "11"),
    ] {
        assert!(!NativeSettingsContext { format, version: raw.into() }.is_valid(), "{raw:?}");
    }
    assert!(
        !NativeSettingsContext {
            format: NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables),
            version: "x".repeat(129)
        }
        .is_valid()
    );
    let context = NativeSettingsContext {
        format: NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables),
        version: "8.4.6".into(),
    };
    let mut wrong = server(culprit_portable_roster::engine_ids::POSTGRES);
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
    let roster = culprit_portable_roster::builtin_roster();
    for (format, owner, raw, expected, product, version, bad_raw) in [
        (
            NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings),
            culprit_portable_roster::engine_ids::POSTGRES,
            "180006",
            DatabaseProduct::from_static("postgres"),
            "PostgreSQL 18.6",
            "18.6",
            "0180006",
        ),
        (
            NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables),
            culprit_portable_roster::engine_ids::MYSQL,
            "8.4.6-log",
            DatabaseProduct::from_static("mysql"),
            "MySQL 8.4.6",
            "8.4.6-log",
            "8.4.6-MariaDB",
        ),
        (
            NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables),
            culprit_portable_roster::engine_ids::MYSQL,
            "5.5.5-11.8.3-MariaDB",
            DatabaseProduct::from_static("mariadb"),
            "MariaDB 11.8.3",
            "11.8.3-MariaDB",
            "11.8.3",
        ),
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server),
            culprit_portable_roster::engine_ids::MSSQL,
            "16",
            DatabaseProduct::from_static("mssql"),
            "SQL Server 16.0",
            "16.0",
            "16.0",
        ),
        // A release that is newer than this build of Culprit.
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server),
            culprit_portable_roster::engine_ids::MSSQL,
            "18",
            DatabaseProduct::from_static("mssql"),
            "SQL Server 18.0",
            "18.0",
            "018",
        ),
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::ManagedInstance),
            culprit_portable_roster::engine_ids::MSSQL,
            "12",
            DatabaseProduct::from_static("mssql"),
            "Azure SQL Managed Instance",
            "12.0",
            "11",
        ),
        (
            NativeSettingsFormat::Mssql(MssqlSettingsFormat::AzureSqlDatabase),
            culprit_portable_roster::engine_ids::MSSQL,
            "12",
            DatabaseProduct::from_static("mssql"),
            "Azure SQL Database",
            "12.0",
            "11",
        ),
    ] {
        for engine in roster.engines().map(|owner| owner.id()) {
            // Deliberately start with unrelated branding and recorded metadata.
            let mut original = server(engine.clone());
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
                let server_view = culprit_model::ResolvedServer::open(&original, admitted).unwrap();
                assert_eq!(
                    server_view.product_descriptor().map(|product| product.id),
                    Some(culprit_model::wire_name(&expected).as_str())
                );
                before["product"] = product.into();
                before["version"] = version.into();
            }
            assert_eq!(serde_json::to_value(&original).unwrap(), before, "{format:?} {engine:?}");
        }
    }
}

fn native_mssql_row(
    catalog: culprit_mssql::catalog::settings::SettingsCatalog,
    field: &str,
) -> culprit_mssql::catalog::settings::SettingRow {
    use culprit_mssql::catalog::settings::{SettingRow, SettingsCatalog};
    use culprit_mssql::query_store::options::OptionNature;
    let nature = if catalog == SettingsCatalog::QueryStore { OptionNature::State } else { OptionNature::Configuration };
    let mut row = SettingRow::new(catalog, field.into(), nature, Some("5".into()));
    if catalog == SettingsCatalog::Server {
        row.value_in_use = Some("8".into());
    }
    row
}

#[test]
fn an_unobserved_value_is_distinct_from_an_unsupported_native_format() {
    use culprit_mssql::catalog::settings::SettingsCatalog;
    use culprit_protocol::settings::SettingObservation;

    let mut row: SettingObservation = native_mssql_row(SettingsCatalog::Scoped, "MAXDOP").into();
    let format = NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server);
    assert!(format.project(&row).is_some());
    row.value = None;
    assert!(format.project(&row).is_none());
    assert!(format.product_version("16").is_some());
}

#[test]
fn every_format_keeps_the_name_under_which_it_is_saved() {
    for (format, name) in [
        (NativeSettingsFormat::Postgres(PostgresSettingsFormat::PostgresSettings), "postgres-settings"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MysqlGlobalVariables), "mysql-global-variables"),
        (NativeSettingsFormat::Mysql(MysqlSettingsFormat::MariaDbGlobalVariables), "maria-db-global-variables"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server), "mssql-settings"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::ManagedInstance), "azure-sql-managed-instance-settings"),
        (NativeSettingsFormat::Mssql(MssqlSettingsFormat::AzureSqlDatabase), "azure-sql-database-settings"),
    ] {
        let saved = serde_json::json!(name);
        assert_eq!(serde_json::to_value(format).unwrap(), saved);
        assert_eq!(serde_json::from_value::<NativeSettingsFormat>(saved).unwrap(), format);
    }
}

#[test]
fn sql_server_settings_require_the_captured_catalog_scope_and_source() {
    use culprit_model::MeasurementScope;
    use culprit_mssql::catalog::settings::SettingsCatalog;
    use culprit_protocol::settings::SettingObservation;

    let context = NativeSettingsContext {
        format: NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server),
        version: "16".into(),
    };
    for (catalog, field) in [
        (SettingsCatalog::Database, "compatibility_level"),
        (SettingsCatalog::Scoped, "MAXDOP"),
        (SettingsCatalog::Server, "cost threshold for parallelism"),
        (SettingsCatalog::QueryStore, "readonly_reason"),
    ] {
        let row = native_mssql_row(catalog, field);
        let live = row.application().unwrap();
        let actual: SettingObservation = row.into();
        assert_eq!(context.project(&actual).as_ref(), Some(&live));
        assert_eq!(culprit_mssql::catalog::settings::project_observation(&actual).as_ref(), Some(&live));
        assert_eq!(live.value, if catalog == SettingsCatalog::Server { "8" } else { "5" });

        let mut swapped = actual.clone();
        swapped.scope =
            if catalog == SettingsCatalog::Server { MeasurementScope::Database } else { MeasurementScope::Server };
        assert!(context.project(&swapped).is_none());
        assert!(culprit_mssql::catalog::settings::project_observation(&swapped).is_none());

        let mut foreign = actual;
        foreign.source = SettingsCatalog::Pool.source().into();
        assert!(context.project(&foreign).is_none());
        assert!(culprit_mssql::catalog::settings::project_observation(&foreign).is_none());
    }
}

#[test]
fn recorded_sql_server_settings_refuse_grouped_and_substituted_source_names() {
    use culprit_mssql::catalog::settings::SettingsCatalog;
    use culprit_protocol::settings::SettingObservation;
    let context = NativeSettingsContext {
        format: NativeSettingsFormat::Mssql(MssqlSettingsFormat::Server),
        version: "16".into(),
    };
    for (catalog, field, wrong) in [
        (SettingsCatalog::Scoped, "MAXDOP", SettingsCatalog::Database),
        (SettingsCatalog::QueryStore, "actual_state_desc", SettingsCatalog::Database),
        (SettingsCatalog::Database, "compatibility_level", SettingsCatalog::Scoped),
        (SettingsCatalog::Server, "cost threshold for parallelism", SettingsCatalog::QueryStore),
    ] {
        let row = native_mssql_row(catalog, field);
        let mut saved: SettingObservation = row.into();
        assert!(context.project(&saved).is_some());
        for source in [culprit_model::coverage::sources::SETTINGS, wrong.source()] {
            saved.source = source.into();
            assert!(context.project(&saved).is_none(), "{catalog:?}: {source}");
            assert!(culprit_mssql::catalog::settings::project_observation(&saved).is_none());
        }
    }
}
