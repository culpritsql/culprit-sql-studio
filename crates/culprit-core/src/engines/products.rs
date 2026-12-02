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

pub type ProductSpec = ProductDescriptor;

impl ProductDescriptor {
    pub fn facts(&self) -> ProductFacts {
        product_facts(self)
    }
}

fn database_product(id: &str) -> Option<DatabaseProduct> {
    Some(match id {
        "clickhouse" => DatabaseProduct::Clickhouse,
        "mssql" => DatabaseProduct::Mssql,
        "postgres" => DatabaseProduct::Postgres,
        "timescale" => DatabaseProduct::Timescale,
        "yugabyte" => DatabaseProduct::Yugabyte,
        "mysql" => DatabaseProduct::Mysql,
        "mariadb" => DatabaseProduct::Mariadb,
        "sqlite" => DatabaseProduct::Sqlite,
        _ => return None,
    })
}

fn product_facts(product: &ProductDescriptor) -> ProductFacts {
    ProductFacts {
        id: database_product(product.id).expect("a built-in product must have a wire id"),
        label: product.label.into(),
        plan_format: product.plan_format.into(),
        prefix: product.prefix.map(str::to_string),
        wait_history_override: product.wait_history_override.map(str::to_string),
    }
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
    use crate::{Engine, ServerInfo};

    #[test]
    fn every_provider_declares_one_default_and_distinct_products() {
        let mut ids = BTreeSet::new();
        for engine in Engine::ALL {
            let products = engine.spec().products();
            assert!(!products.is_empty(), "{engine:?}");
            assert_eq!(products.iter().filter(|p| p.prefix.is_none()).count(), 1, "{engine:?}");
            assert!(products[0].prefix.is_none(), "{engine:?}");
            assert_eq!(products[0].label, engine.label());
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
            assert_eq!(server.product_descriptor().map(|product| product.facts().id), Some(expected), "{product}");
            assert_eq!(server.name(), label, "{product}");
            assert_eq!(
                server.product_descriptor().is_some_and(|product| product.slow_log_table_lock_time_counts_run),
                expected == DatabaseProduct::Mariadb
            );
            assert_eq!(server.engine, engine);
        }
    }

    #[test]
    fn product_resolution_preserves_base_order_and_prefix() {
        let cases = [
            (Engine::Clickhouse, &[DatabaseProduct::Clickhouse][..]),
            (Engine::Mssql, &[DatabaseProduct::Mssql][..]),
            (Engine::Mysql, &[DatabaseProduct::Mysql, DatabaseProduct::Mariadb][..]),
            (Engine::Postgres, &[DatabaseProduct::Postgres, DatabaseProduct::Timescale][..]),
            (Engine::Sqlite, &[DatabaseProduct::Sqlite][..]),
            (Engine::Yugabyte, &[DatabaseProduct::Yugabyte][..]),
        ];
        for (engine, products) in cases {
            let profile = engine.spec();
            let declared: Vec<_> = profile.products().iter().map(|product| product.facts().id).collect();
            assert_eq!(declared, products, "{engine:?}");
            for recorded in ["", "UNKNOWN", " MariaDB 11", "mariadb 11", " TimescaleDB", "Timescaledb", "Other MariaDB"]
            {
                assert_eq!(profile.product(recorded).unwrap().facts().id, products[0], "{engine:?}: {recorded:?}");
            }
            for recorded in ["MariaDB", "MariaDB-extra", "MariaDB 11.8.9"] {
                let product = profile.product(recorded).unwrap();
                let id = product.facts().id;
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
                let id = product.facts().id;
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
    fn exported_facts_retain_the_core_product_rules() {
        for engine in Engine::ALL {
            let facts = engine.facts();
            let json = serde_json::to_string(&facts).unwrap();
            let decoded: super::super::EngineFacts = serde_json::from_str(&json).unwrap();
            for (spec, fact) in engine.spec().products().iter().zip(&decoded.products) {
                assert_eq!(database_product(spec.id), Some(fact.id));
                assert_eq!(spec.label, fact.label);
                assert_eq!(spec.plan_format, fact.plan_format);
                assert_eq!(spec.prefix, fact.prefix.as_deref());
            }
        }
    }
}
