//! How PostgreSQL creates and drops an index of a partitioned table.
use crate::{
    advice_fragments::{self as sql, family},
    dialect::Postgres,
};
use culprit_postgres_family_portable::partitioned::Partitioned;

pub static PARTITIONED: Partitioned = Partitioned {
    ordinary: &Postgres,
    syntax: &sql::ADVICE_SYNTAX,
    build: sql::INDEX_CONCURRENTLY,
    orders_every_key: false,
    before_attaching: None,
    drop_stops_others: Some(culprit_model::catalog_key!("core.engines.postgres.drop_index.partitioned")),
};

#[cfg(test)]
mod tests;
