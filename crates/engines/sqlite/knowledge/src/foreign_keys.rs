//! Rows that break a declared foreign key, as `PRAGMA foreign_key_check` names them.
//!
//! SQLite enforces a foreign key only on a connection that ran `PRAGMA foreign_keys = ON`, and the file doesn't say
//! which connections did. The rows that a connection without it left behind are the proof.
use std::collections::{BTreeMap, HashSet};

use culprit_model::{Coverage, EngineOwners, Error, ErrorCode, Result, catalog::ForeignKey, i18n::Message, message};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    catalog::{field, optional},
    invalid,
    reads::FOREIGN_KEY_CHECK_SOURCE,
    scan::{ScanSession, foreign_key_name},
    session::NativeRow,
};

/// Rows that are read for one table. One more could be about another key, so then no key of the table is counted.
pub const ROWS_READ: usize = 1_000;
/// Rows of one key that keep their row ID.
pub const ROWS_NAMED: usize = 20;

/// SQLite finds these rows one by one, so `LIMIT` also ends the search.
pub const BROKEN_ROWS: &str = "/* culprit */ SELECT CAST(\"rowid\" AS TEXT), fkid \
    FROM pragma_foreign_key_check(?1, 'main') LIMIT 1000";

/// The keys with such rows. The coverage of the read says which tables weren't checked.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct BrokenForeignKeys {
    pub keys: Vec<BrokenForeignKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct BrokenForeignKey {
    pub table: String,
    pub columns: Vec<String>,
    pub parent: String,
    pub rows: u32,
    /// The read stopped at its limit, so there can be more rows.
    pub more: bool,
    /// The first [`ROWS_NAMED`] of them. A `WITHOUT ROWID` table has none, and a shared copy leaves them out, because a
    /// row ID can be the value of a key.
    pub row_ids: Vec<String>,
}

/// Check each table that declares a key, in the time that the scan has for reads of the whole file.
pub(crate) fn read(
    session: &mut impl ScanSession,
    allowed: std::result::Result<u32, Message>,
    declared: &[ForeignKey],
    coverage: &mut Coverage,
) -> Option<BrokenForeignKeys> {
    let source = &FOREIGN_KEY_CHECK_SOURCE;
    let mut seen = HashSet::new();
    let tables = declared.iter().map(|key| key.table.as_str()).filter(|table| seen.insert(*table)).collect::<Vec<_>>();
    if tables.is_empty() {
        coverage.not_applicable(source, message!("provider.sqlite.foreign_keys.none_declared"));
        return None;
    }
    if let Err(why) = allowed {
        coverage
            .source_failed(source, &Error::internal(message!("provider.sqlite.foreign_keys.not_checked", why = why)));
        return None;
    }
    let mut found = BrokenForeignKeys::default();
    for (checked, table) in tables.iter().enumerate() {
        match session.read_whole_file(BROKEN_ROWS, &[table]).and_then(|rows| broken_keys(table, &rows, declared)) {
            Ok(keys) => found.keys.extend(keys),
            Err(error) if error.code == ErrorCode::Timeout => {
                let (checked, tables) = (checked as u64, tables.len() as u64);
                let left = message!("provider.sqlite.foreign_keys.time_over", checked = checked, n = tables);
                coverage.partial(source, left);
                break;
            }
            Err(error) => coverage.partial_table(
                source,
                &format!("main.{table}"),
                message!("provider.sqlite.foreign_keys.refused", table = *table, error = error.message_source()),
            ),
        }
    }
    let rows = found.keys.iter().map(|key| key.rows as usize).sum();
    if !coverage.outcomes().iter().any(|outcome| outcome.source == source.name) {
        coverage.completed(source, rows);
    }
    (rows > 0).then_some(found)
}

fn broken_keys(table: &str, rows: &[NativeRow], declared: &[ForeignKey]) -> Result<Vec<BrokenForeignKey>> {
    let mut keys = BTreeMap::<u32, (u32, Vec<String>)>::new();
    for row in rows {
        let (count, row_ids) = keys.entry(field(row, 1)?).or_default();
        *count += 1;
        if row_ids.len() < ROWS_NAMED {
            row_ids.extend(optional(row, 0)?.map(str::to_owned));
        }
    }
    let more = rows.len() >= ROWS_READ;
    keys.into_iter()
        .map(|(id, (rows, row_ids))| {
            let name = foreign_key_name(table, id);
            let key = declared.iter().find(|key| key.table == table && key.name == name).ok_or_else(invalid)?;
            let (columns, parent) = (key.columns.clone(), key.ref_table.clone());
            Ok(BrokenForeignKey { table: table.into(), columns, parent, rows, more, row_ids })
        })
        .collect()
}

#[cfg(test)]
mod tests;
