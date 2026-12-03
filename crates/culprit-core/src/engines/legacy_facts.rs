//! The product wire tags emitted for the existing interface.

use super::{DatabaseProduct, ProductDescriptor, ProductFacts};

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

pub(super) fn product_facts(product: &ProductDescriptor) -> ProductFacts {
    ProductFacts {
        id: database_product(product.id).expect("a built-in product must have a wire id"),
        label: product.label.into(),
        plan_format: product.plan_format.into(),
        prefix: product.prefix.map(str::to_string),
        wait_history_override: product.wait_history_override.map(str::to_string),
    }
}
