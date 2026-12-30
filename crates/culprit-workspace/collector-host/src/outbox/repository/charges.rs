//! What the limits of the queue count. Every read and every write asks for it, and a sum over all rows made each of them
//! slower the longer the archive was away. So the journal keeps the totals itself: triggers change them in the
//! transaction that changes a row, whoever writes it.
use super::{JournalRead, OutboxProblem, bytes_from_sql, problem};
use crate::outbox::records;
use culprit_model::{Result, locate_error};
use std::fmt::Write as _;

/// What each row of a table charges. Its owner declares it beside the table.
pub(in crate::outbox) struct Charge {
    /// Of the total, and of the triggers that keep it.
    pub name: &'static str,
    pub table: &'static str,
    /// The bytes of one row in SQL, with `$.` before each column. It must not be NULL.
    pub bytes: &'static str,
}

const CAPTURES: Charge = Charge { name: "captures", table: "captures", bytes: "$.charged_bytes" };

fn all() -> impl Iterator<Item = &'static Charge> {
    std::iter::once(&CAPTURES).chain(records::CHARGES.iter().copied().flatten())
}

/// The totals of an empty journal, after its tables.
pub(super) fn schema() -> String {
    let mut schema = "CREATE TABLE charges(name TEXT PRIMARY KEY,rows INTEGER NOT NULL CHECK(rows>=0),
        bytes INTEGER NOT NULL CHECK(bytes>=0)) WITHOUT ROWID;"
        .to_owned();
    for Charge { name, table, bytes } in all() {
        let [new, old] = ["new.", "old."].map(|row| bytes.replace("$.", row));
        write!(
            schema,
            "INSERT INTO charges VALUES('{name}',0,0);
             CREATE TRIGGER {name}_added AFTER INSERT ON {table} BEGIN
               UPDATE charges SET rows=rows+1,bytes=bytes+({new}) WHERE name='{name}'; END;
             CREATE TRIGGER {name}_removed AFTER DELETE ON {table} BEGIN
               UPDATE charges SET rows=rows-1,bytes=bytes-({old}) WHERE name='{name}'; END;
             CREATE TRIGGER {name}_changed AFTER UPDATE ON {table} WHEN ({new})<>({old}) BEGIN
               UPDATE charges SET bytes=bytes+(({new})-({old})) WHERE name='{name}'; END;"
        )
        .expect("a string takes everything");
    }
    schema
}

/// The rows and the bytes of one total.
fn of(conn: &JournalRead<'_>, name: &str) -> Result<(u32, u64)> {
    let mut kept = conn.db().prepare_cached("SELECT rows,bytes FROM charges WHERE name=?1").map_err(failed_here!())?;
    let (rows, bytes) = kept.query_row([name], |row| Ok((row.get(0)?, row.get(1)?))).map_err(failed_here!())?;
    Ok((rows, bytes_from_sql(bytes)?))
}

/// How many captures there are, and what they charge without their records.
pub(super) fn captures(conn: &JournalRead<'_>) -> Result<(u32, u64)> {
    of(conn, CAPTURES.name)
}

/// What the tables of one store charge.
pub(in crate::outbox) fn bytes_of(conn: &JournalRead<'_>, store: &[Charge]) -> Result<u64> {
    store.iter().map(|charge| of(conn, charge.name).map(|(_, bytes)| bytes)).sum()
}

/// What everything but the captures charges.
pub(super) fn records(conn: &JournalRead<'_>) -> Result<u64> {
    let mut kept = conn.db().prepare_cached("SELECT bytes FROM charges WHERE name<>?1").map_err(failed_here!())?;
    let mut rows = kept.query([CAPTURES.name]).map_err(failed_here!())?;
    let mut total = 0_u64;
    while let Some(row) = rows.next().map_err(failed_here!())? {
        let bytes = bytes_from_sql(row.get(0).map_err(failed_here!())?)?;
        total = total.checked_add(bytes).ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
    }
    Ok(total)
}

/// Every total beside what a count of its rows finds. One statement asks for both, because a collector may be writing.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn assert_counted(conn: &JournalRead<'_>) {
    for Charge { name, table, bytes } in all() {
        let bytes = bytes.replace("$.", "");
        let both = format!(
            "SELECT rows,bytes,(SELECT count(*) FROM {table}),(SELECT coalesce(sum({bytes}),0) FROM {table})
             FROM charges WHERE name=?1"
        );
        let [rows, bytes, counted, charged]: [i64; 4] =
            conn.db().query_row(&both, [name], |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])).unwrap();
        assert_eq!((rows, bytes), (counted, charged), "the total of {name} is not what its rows charge");
    }
}
