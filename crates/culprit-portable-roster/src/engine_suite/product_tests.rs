use crate as culprit_portable_roster;
use std::collections::BTreeSet;

use culprit_model::IndexVisibility;
use culprit_model::TextSpec;
use culprit_model::{DatabaseProduct, HistogramStrategy, ProductDescriptor, ProductFacts};
use culprit_model::{EngineId, ServerInfo};

#[test]
fn every_provider_declares_one_default_and_distinct_products() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut ids = BTreeSet::new();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let products = fixture_owner.spec().products();
        assert!(!products.is_empty(), "{engine:?}");
        assert_eq!(products.iter().filter(|p| p.prefix.is_none()).count(), 1, "{engine:?}");
        assert!(products[0].prefix.is_none(), "{engine:?}");
        assert_eq!(products[0].label, fixture_owner.label());
        for product in products {
            assert!(ids.insert(product.id), "duplicate product {:?}", product.id);
            assert!(!product.label.is_empty());
            assert!(!product.plan_format.trim().is_empty(), "{:?} needs a native plan description", product.id);
        }
    }
}

#[test]
fn product_identity_does_not_change_execution_family() {
    for (engine, product, expected, label) in [
        (
            culprit_portable_roster::engine_ids::MSSQL,
            "SQL Server 2025",
            DatabaseProduct::from_static("mssql"),
            "SQL Server",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            "PostgreSQL 18.6",
            DatabaseProduct::from_static("postgres"),
            "PostgreSQL",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            "TimescaleDB 2.31.0 (PostgreSQL 17.11)",
            DatabaseProduct::from_static("timescale"),
            "TimescaleDB",
        ),
        (
            culprit_portable_roster::engine_ids::YUGABYTE,
            "YugabyteDB 2026.1",
            DatabaseProduct::from_static("yugabyte"),
            "YugabyteDB",
        ),
        (culprit_portable_roster::engine_ids::MYSQL, "MySQL 8.4", DatabaseProduct::from_static("mysql"), "MySQL"),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            "MariaDB 11.8.9",
            DatabaseProduct::from_static("mariadb"),
            "MariaDB",
        ),
        (culprit_portable_roster::engine_ids::SQLITE, "SQLite", DatabaseProduct::from_static("sqlite"), "SQLite"),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            "MariaDB 11.8.9",
            DatabaseProduct::from_static("postgres"),
            "PostgreSQL",
        ),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            "TimescaleDB 2.31",
            DatabaseProduct::from_static("mysql"),
            "MySQL",
        ),
    ] {
        let server = ServerInfo {
            engine: engine.clone(),
            product: product.into(),
            version: String::new(),
            edition: None,
            cloud: None,
            platform: None,
            database: "test".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: vec![],
            missing: vec![],
        };
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let server_view = culprit_model::ResolvedServer::open(&server, roster.require(&engine).unwrap()).unwrap();
        assert_eq!(
            server_view.product_descriptor().map(|product| ProductFacts::from(product).id),
            Some(expected.clone()),
            "{product}"
        );
        assert_eq!(server_view.name(), label, "{product}");
        assert_eq!(
            server_view.product_descriptor().is_some_and(|product| product.slow_log_table_lock_time_counts_run),
            expected == DatabaseProduct::from_static("mariadb")
        );
        assert_eq!(server.engine, engine);
    }
}

#[test]
fn product_resolution_preserves_base_order_and_prefix() {
    let roster = culprit_portable_roster::builtin_roster();
    let cases = [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, &[DatabaseProduct::from_static("clickhouse")][..]),
        (culprit_portable_roster::engine_ids::MSSQL, &[DatabaseProduct::from_static("mssql")][..]),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            &[DatabaseProduct::from_static("mysql"), DatabaseProduct::from_static("mariadb")][..],
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            &[DatabaseProduct::from_static("postgres"), DatabaseProduct::from_static("timescale")][..],
        ),
        (culprit_portable_roster::engine_ids::SQLITE, &[DatabaseProduct::from_static("sqlite")][..]),
        (culprit_portable_roster::engine_ids::YUGABYTE, &[DatabaseProduct::from_static("yugabyte")][..]),
    ];
    for (engine, products) in cases {
        let profile = super::fixture_engine(&roster, &engine).spec();
        let declared: Vec<_> = profile.products().iter().map(|product| ProductFacts::from(product).id).collect();
        assert_eq!(declared, products, "{engine:?}");
        for recorded in ["", "UNKNOWN", " MariaDB 11", "mariadb 11", " TimescaleDB", "Timescaledb", "Other MariaDB"] {
            assert_eq!(
                ProductFacts::from(profile.product(recorded).unwrap()).id,
                products[0],
                "{engine:?}: {recorded:?}"
            );
        }
        for recorded in ["MariaDB", "MariaDB-extra", "MariaDB 11.8.9"] {
            let product = profile.product(recorded).unwrap();
            let id = ProductFacts::from(product).id;
            if engine == culprit_portable_roster::engine_ids::MYSQL {
                assert_eq!(
                    (id, product.label, product.wait_history_override),
                    (DatabaseProduct::from_static("mariadb"), "MariaDB", Some("ui.waits_panel.no_history.mariadb"),)
                );
            } else {
                assert_eq!(id, products[0], "{engine:?}: {recorded:?}");
            }
        }
        for recorded in ["TimescaleDB", "TimescaleDB-tail", "TimescaleDB 2.31"] {
            let product = profile.product(recorded).unwrap();
            let id = ProductFacts::from(product).id;
            if engine == culprit_portable_roster::engine_ids::POSTGRES {
                assert_eq!(
                    (id, product.label, product.wait_history_override),
                    (DatabaseProduct::from_static("timescale"), "TimescaleDB", None,)
                );
            } else {
                assert_eq!(id, products[0], "{engine:?}: {recorded:?}");
            }
        }
    }
    for (product, tag) in [
        (DatabaseProduct::from_static("clickhouse"), "clickhouse"),
        (DatabaseProduct::from_static("mssql"), "mssql"),
        (DatabaseProduct::from_static("mysql"), "mysql"),
        (DatabaseProduct::from_static("mariadb"), "mariadb"),
        (DatabaseProduct::from_static("postgres"), "postgres"),
        (DatabaseProduct::from_static("timescale"), "timescale"),
        (DatabaseProduct::from_static("sqlite"), "sqlite"),
        (DatabaseProduct::from_static("yugabyte"), "yugabyte"),
    ] {
        let serialized = serde_json::to_string(&product).unwrap();
        assert_eq!(serialized, format!("{tag:?}"));
        assert_eq!(serde_json::from_str::<DatabaseProduct>(&serialized).unwrap(), product);
    }
    assert_eq!(serde_json::from_str::<DatabaseProduct>(r#""unknown""#).unwrap().as_str(), "unknown");
}

#[test]
fn product_descriptors_pin_all_builtin_rows() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let expected: &[ProductDescriptor] = match engine {
            ref owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE => &[ProductDescriptor {
                id: "clickhouse",
                label: "ClickHouse",
                plan_format: "core.engines.clickhouse.plan_format",
                prefix: None,
                wait_history_override: None,
                index_visibility: None,
                allows_set_persist: false,
                sequence_advice: None,
                histogram: None,
                slow_log_table_lock_time_counts_run: false,
                has_userstat_index_counters: false,
            }],
            ref owner if *owner == culprit_portable_roster::engine_ids::MSSQL => &[ProductDescriptor {
                id: "mssql",
                label: "SQL Server",
                plan_format: "core.engines.mssql.plan_format",
                prefix: None,
                wait_history_override: None,
                index_visibility: None,
                allows_set_persist: false,
                sequence_advice: None,
                histogram: None,
                slow_log_table_lock_time_counts_run: false,
                has_userstat_index_counters: false,
            }],
            ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => &[
                ProductDescriptor {
                    id: "mysql",
                    label: "MySQL",
                    plan_format: "core.engines.mysql.plan_format",
                    prefix: None,
                    wait_history_override: None,
                    index_visibility: Some(IndexVisibility::Invisible),
                    allows_set_persist: true,
                    sequence_advice: Some(TextSpec {
                        key: culprit_model::catalog_key!("check.chatty_query.sequence.mysql"),
                        args: &[],
                    }),
                    histogram: Some(HistogramStrategy::AnalyzeUpdateHistogram),
                    slow_log_table_lock_time_counts_run: false,
                    has_userstat_index_counters: false,
                },
                ProductDescriptor {
                    id: "mariadb",
                    label: "MariaDB",
                    plan_format: "core.engines.mysql.mariadb_plan_format",
                    prefix: Some("MariaDB"),
                    wait_history_override: Some("ui.waits_panel.no_history.mariadb"),
                    index_visibility: Some(IndexVisibility::Ignored),
                    allows_set_persist: false,
                    sequence_advice: Some(TextSpec {
                        key: culprit_model::catalog_key!("check.chatty_query.sequence.mariadb"),
                        args: &[],
                    }),
                    histogram: Some(HistogramStrategy::AnalyzePersistent),
                    slow_log_table_lock_time_counts_run: true,
                    has_userstat_index_counters: true,
                },
            ],
            ref owner if *owner == culprit_portable_roster::engine_ids::POSTGRES => &[
                ProductDescriptor {
                    id: "postgres",
                    label: "PostgreSQL",
                    plan_format: "core.engines.postgres.plan_format",
                    prefix: None,
                    wait_history_override: None,
                    index_visibility: None,
                    allows_set_persist: false,
                    sequence_advice: None,
                    histogram: None,
                    slow_log_table_lock_time_counts_run: false,
                    has_userstat_index_counters: false,
                },
                ProductDescriptor {
                    id: "timescale",
                    label: "TimescaleDB",
                    plan_format: "core.engines.postgres.timescale_plan_format",
                    prefix: Some("TimescaleDB"),
                    wait_history_override: None,
                    index_visibility: None,
                    allows_set_persist: false,
                    sequence_advice: None,
                    histogram: None,
                    slow_log_table_lock_time_counts_run: false,
                    has_userstat_index_counters: false,
                },
            ],
            ref owner if *owner == culprit_portable_roster::engine_ids::SQLITE => &[ProductDescriptor {
                id: "sqlite",
                label: "SQLite",
                plan_format: "core.engines.sqlite.plan_format",
                prefix: None,
                wait_history_override: None,
                index_visibility: None,
                allows_set_persist: false,
                sequence_advice: None,
                histogram: None,
                slow_log_table_lock_time_counts_run: false,
                has_userstat_index_counters: false,
            }],
            ref owner if *owner == culprit_portable_roster::engine_ids::YUGABYTE => &[ProductDescriptor {
                id: "yugabyte",
                label: "YugabyteDB",
                plan_format: "core.engines.yugabyte.plan_format",
                prefix: None,
                wait_history_override: None,
                index_visibility: None,
                allows_set_persist: false,
                sequence_advice: None,
                histogram: None,
                slow_log_table_lock_time_counts_run: false,
                has_userstat_index_counters: false,
            }],
            _ => unreachable!("fixture owner outside the built-in roster"),
        };
        let actual = fixture_owner.spec().products();
        assert_eq!(actual.len(), expected.len(), "{engine}: product count");
        for (&actual, expected) in actual.iter().zip(expected) {
            assert_product_descriptor(engine.clone(), actual, expected);
        }
    }
}

fn assert_product_descriptor(engine: EngineId, actual: ProductDescriptor, expected: &ProductDescriptor) {
    let ProductDescriptor {
        id,
        label,
        plan_format,
        prefix,
        wait_history_override,
        index_visibility,
        allows_set_persist,
        sequence_advice,
        histogram,
        slow_log_table_lock_time_counts_run,
        has_userstat_index_counters,
    } = actual;
    let product = format!("{engine}/{}", expected.id);
    assert_eq!(id, expected.id, "{product}: id");
    assert_eq!(label, expected.label, "{product}: label");
    assert_eq!(plan_format, expected.plan_format, "{product}: plan_format");
    assert_eq!(prefix, expected.prefix, "{product}: prefix");
    assert_eq!(wait_history_override, expected.wait_history_override, "{product}: wait_history_override");
    assert_eq!(index_visibility, expected.index_visibility, "{product}: index_visibility");
    assert_eq!(allows_set_persist, expected.allows_set_persist, "{product}: allows_set_persist");
    let text_fields = |text: TextSpec| {
        let TextSpec { key, args } = text;
        (key, args)
    };
    assert_eq!(
        sequence_advice.map(text_fields),
        expected.sequence_advice.map(text_fields),
        "{product}: sequence_advice"
    );
    assert_eq!(histogram, expected.histogram, "{product}: histogram");
    assert_eq!(
        slow_log_table_lock_time_counts_run, expected.slow_log_table_lock_time_counts_run,
        "{product}: slow_log_table_lock_time_counts_run"
    );
    assert_eq!(
        has_userstat_index_counters, expected.has_userstat_index_counters,
        "{product}: has_userstat_index_counters"
    );
}

#[test]
fn exported_facts_retain_the_core_product_rules() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in roster.engines() {
        let facts = engine.facts();
        let json = serde_json::to_string(&facts).unwrap();
        let decoded: culprit_model::EngineFacts = serde_json::from_str(&json).unwrap();
        let products = engine.spec().products();
        assert_eq!(decoded.products.len(), products.len(), "{engine}");
        for (spec, fact) in products.iter().zip(decoded.products) {
            let ProductFacts { id, label, plan_format, prefix, wait_history_override } = fact;
            let product = spec.id;
            assert_eq!(culprit_model::wire_name(&id), product, "{engine}: product order");
            assert_eq!(label, spec.label, "{engine}/{product}: label");
            assert_eq!(plan_format, spec.plan_format, "{engine}/{product}: plan format");
            assert_eq!(prefix.as_deref(), spec.prefix, "{engine}/{product}: prefix");
            assert_eq!(
                wait_history_override.as_deref(),
                spec.wait_history_override,
                "{engine}/{product}: wait history override"
            );
        }
    }
}
