use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::presentation::TextSpec;

/// The database product a provider identified. Product branding does not select an execution provider.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[ts(export)]
pub enum DatabaseProduct {
    Clickhouse,
    Mssql,
    Postgres,
    Timescale,
    Yugabyte,
    Mysql,
    Mariadb,
    Sqlite,
}

/// Product identity and policy owned by its engine.
#[derive(Clone, Copy, Debug)]
pub struct ProductDescriptor {
    pub id: &'static str,
    pub label: &'static str,
    /// Message key: the native plan formats a person can open without a connection.
    pub plan_format: &'static str,
    /// Named variants match this recorded product prefix; a primary product has no prefix.
    pub prefix: Option<&'static str>,
    pub wait_history_override: Option<&'static str>,
    pub index_visibility: Option<IndexVisibility>,
    pub allows_set_persist: bool,
    pub sequence_advice: Option<TextSpec>,
    pub histogram: Option<HistogramStrategy>,
    pub slow_log_table_lock_time_counts_run: bool,
    pub has_userstat_index_counters: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexVisibility {
    Invisible,
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistogramStrategy {
    AnalyzeUpdateHistogram,
    AnalyzePersistent,
}

/// The same product identities and recognition rules consumed by the UI.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct ProductFacts {
    pub id: DatabaseProduct,
    pub label: String,
    /// Message key: the native plan formats a person can open without a connection.
    pub plan_format: String,
    pub prefix: Option<String>,
    pub wait_history_override: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::engines::legacy_facts::product_facts;
    use crate::{Engine, ServerInfo};

    #[test]
    fn every_provider_declares_one_default_and_distinct_products() {
        let roster = crate::builtin_roster();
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
            (Engine::Mssql, "SQL Server 2025", DatabaseProduct::Mssql, "SQL Server"),
            (Engine::Postgres, "PostgreSQL 18.6", DatabaseProduct::Postgres, "PostgreSQL"),
            (Engine::Postgres, "TimescaleDB 2.31.0 (PostgreSQL 17.11)", DatabaseProduct::Timescale, "TimescaleDB"),
            (Engine::Yugabyte, "YugabyteDB 2026.1", DatabaseProduct::Yugabyte, "YugabyteDB"),
            (Engine::Mysql, "MySQL 8.4", DatabaseProduct::Mysql, "MySQL"),
            (Engine::Mysql, "MariaDB 11.8.9", DatabaseProduct::Mariadb, "MariaDB"),
            (Engine::Sqlite, "SQLite", DatabaseProduct::Sqlite, "SQLite"),
            (Engine::Postgres, "MariaDB 11.8.9", DatabaseProduct::Postgres, "PostgreSQL"),
            (Engine::Mysql, "TimescaleDB 2.31", DatabaseProduct::Mysql, "MySQL"),
        ] {
            let server = ServerInfo {
                engine,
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
            let roster = crate::Roster::new([engine]).unwrap();
            let server_view = crate::ResolvedServer::open(&server, roster.require(&engine).unwrap()).unwrap();
            assert_eq!(
                server_view.product_descriptor().map(|product| product_facts(product).id),
                Some(expected),
                "{product}"
            );
            assert_eq!(server_view.name(), label, "{product}");
            assert_eq!(
                server_view.product_descriptor().is_some_and(|product| product.slow_log_table_lock_time_counts_run),
                expected == DatabaseProduct::Mariadb
            );
            assert_eq!(server.engine, engine);
        }
    }

    #[test]
    fn product_resolution_preserves_base_order_and_prefix() {
        let roster = crate::builtin_roster();
        let cases = [
            (Engine::Clickhouse, &[DatabaseProduct::Clickhouse][..]),
            (Engine::Mssql, &[DatabaseProduct::Mssql][..]),
            (Engine::Mysql, &[DatabaseProduct::Mysql, DatabaseProduct::Mariadb][..]),
            (Engine::Postgres, &[DatabaseProduct::Postgres, DatabaseProduct::Timescale][..]),
            (Engine::Sqlite, &[DatabaseProduct::Sqlite][..]),
            (Engine::Yugabyte, &[DatabaseProduct::Yugabyte][..]),
        ];
        for (engine, products) in cases {
            let profile = crate::test_support::engine(&roster, &engine).spec();
            let declared: Vec<_> = profile.products().iter().map(|product| product_facts(product).id).collect();
            assert_eq!(declared, products, "{engine:?}");
            for recorded in ["", "UNKNOWN", " MariaDB 11", "mariadb 11", " TimescaleDB", "Timescaledb", "Other MariaDB"]
            {
                assert_eq!(
                    product_facts(profile.product(recorded).unwrap()).id,
                    products[0],
                    "{engine:?}: {recorded:?}"
                );
            }
            for recorded in ["MariaDB", "MariaDB-extra", "MariaDB 11.8.9"] {
                let product = profile.product(recorded).unwrap();
                let id = product_facts(product).id;
                if engine == Engine::Mysql {
                    assert_eq!(
                        (id, product.label, product.wait_history_override),
                        (DatabaseProduct::Mariadb, "MariaDB", Some("ui.waits_panel.no_history.mariadb"),)
                    );
                } else {
                    assert_eq!(id, products[0], "{engine:?}: {recorded:?}");
                }
            }
            for recorded in ["TimescaleDB", "TimescaleDB-tail", "TimescaleDB 2.31"] {
                let product = profile.product(recorded).unwrap();
                let id = product_facts(product).id;
                if engine == Engine::Postgres {
                    assert_eq!(
                        (id, product.label, product.wait_history_override),
                        (DatabaseProduct::Timescale, "TimescaleDB", None,)
                    );
                } else {
                    assert_eq!(id, products[0], "{engine:?}: {recorded:?}");
                }
            }
        }
        for (product, tag) in [
            (DatabaseProduct::Clickhouse, "clickhouse"),
            (DatabaseProduct::Mssql, "mssql"),
            (DatabaseProduct::Mysql, "mysql"),
            (DatabaseProduct::Mariadb, "mariadb"),
            (DatabaseProduct::Postgres, "postgres"),
            (DatabaseProduct::Timescale, "timescale"),
            (DatabaseProduct::Sqlite, "sqlite"),
            (DatabaseProduct::Yugabyte, "yugabyte"),
        ] {
            let serialized = serde_json::to_string(&product).unwrap();
            assert_eq!(serialized, format!("{tag:?}"));
            assert_eq!(serde_json::from_str::<DatabaseProduct>(&serialized).unwrap(), product);
        }
        assert!(serde_json::from_str::<DatabaseProduct>(r#""unknown""#).is_err());
    }

    #[test]
    fn product_descriptors_pin_all_builtin_rows() {
        let roster = crate::builtin_roster();
        for fixture_owner in roster.engines() {
            let engine = fixture_owner.id();
            let expected: &[ProductDescriptor] = match engine {
                Engine::Clickhouse => &[ProductDescriptor {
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
                Engine::Mssql => &[ProductDescriptor {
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
                Engine::Mysql => &[
                    ProductDescriptor {
                        id: "mysql",
                        label: "MySQL",
                        plan_format: "core.engines.mysql.plan_format",
                        prefix: None,
                        wait_history_override: None,
                        index_visibility: Some(IndexVisibility::Invisible),
                        allows_set_persist: true,
                        sequence_advice: Some(TextSpec {
                            key: crate::catalog_key!("check.chatty_query.sequence.mysql"),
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
                            key: crate::catalog_key!("check.chatty_query.sequence.mariadb"),
                            args: &[],
                        }),
                        histogram: Some(HistogramStrategy::AnalyzePersistent),
                        slow_log_table_lock_time_counts_run: true,
                        has_userstat_index_counters: true,
                    },
                ],
                Engine::Postgres => &[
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
                Engine::Sqlite => &[ProductDescriptor {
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
                Engine::Yugabyte => &[ProductDescriptor {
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
            };
            let actual = fixture_owner.spec().products();
            assert_eq!(actual.len(), expected.len(), "{engine}: product count");
            for (&actual, expected) in actual.iter().zip(expected) {
                assert_product_descriptor(engine, actual, expected);
            }
        }
    }

    fn assert_product_descriptor(engine: Engine, actual: ProductDescriptor, expected: &ProductDescriptor) {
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
        let roster = crate::builtin_roster();
        for engine in roster.engines() {
            let facts = engine.facts();
            let json = serde_json::to_string(&facts).unwrap();
            let decoded: super::super::EngineFacts = serde_json::from_str(&json).unwrap();
            let products = engine.spec().products();
            assert_eq!(decoded.products.len(), products.len(), "{engine}");
            for (spec, fact) in products.iter().zip(decoded.products) {
                let ProductFacts { id, label, plan_format, prefix, wait_history_override } = fact;
                let product = spec.id;
                assert_eq!(crate::model::wire_name(&id), product, "{engine}: product order");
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
}
