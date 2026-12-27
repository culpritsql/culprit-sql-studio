//! How YugabyteDB creates and drops an index of a partitioned table.
//!
//! It lets others write while it builds the index of a single table. A partitioned one gets its index in one go
//! (`NONCONCURRENTLY`), and that fails as soon as somebody writes: "Restart read required", on 2026.1. So every partition
//! gets its part on its own here, too.
//!
//! It can't rebuild an index, and drops no part of one that is attached. So an invalid part must not be attached.
use crate::{advice_fragments as sql, dialect::Yugabyte};
use culprit_postgres_family_portable::partitioned::Partitioned;

pub static PARTITIONED: Partitioned = Partitioned {
    ordinary: &Yugabyte,
    syntax: &sql::ADVICE_SYNTAX,
    build: sql::family::INDEX_KW,
    orders_every_key: true,
    before_attaching: Some(sql::ATTACH_ONLY_VALID),
    drop_stops_others: None,
};

#[cfg(test)]
mod tests;
