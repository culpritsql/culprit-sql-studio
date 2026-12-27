//! The question whether somebody builds an index that isn't valid.

use culprit_postgres_portable::index_builds::{LISTS_BUILDS, builders};

use crate::family::index_builds::{INCOMPLETE, LEFT, RUNNING};

/// The answer for each index `x` of `pg_index`, with `i` for its row in `pg_class`. The server copies all its locks for one question, so they are only read
/// if there is an invalid index and something is being built. A build on a part of a table is one on the table.
pub fn answer_sql(version_num: u32) -> String {
    let (view, modes) = builders(version_num >= LISTS_BUILDS * 10_000);
    format!(
        "CASE WHEN x.indisvalid AND x.indisready THEN NULL
              WHEN i.relkind = 'I' THEN '{INCOMPLETE}'
              WHEN pg_is_in_recovery() THEN NULL
              WHEN NOT EXISTS (SELECT 1 FROM {view}) THEN '{LEFT}'
              WHEN x.indrelid IN (SELECT unnest(ARRAY[l.relation, part.inhparent]) FROM {view} p
                                    JOIN pg_locks l ON l.pid = p.pid AND l.database = p.datid
                                    LEFT JOIN pg_inherits part ON part.inhrelid = l.relation
                                   WHERE l.locktype = 'relation' AND l.mode IN ({modes})) THEN '{RUNNING}'
              ELSE '{LEFT}' END"
    )
}

#[cfg(test)]
mod tests;
