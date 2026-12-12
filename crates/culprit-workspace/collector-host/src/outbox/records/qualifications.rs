//! The binding inventory shares the capture transaction with its independent artifact pins.
use super::*;
use culprit_collector::capture_read::{CompletedCaptureBudget, ReadControl};

const MAX_QUALIFICATION_BINDINGS: u32 = 256;
pub(crate) const MAX_BINDING_BYTES: usize = 128 * 1024;

pub(crate) fn lookup(conn: &JournalRead<'_>, connection: &str, recipe_id: &str) -> Result<Option<String>> {
    conn.db()
        .query_row(
            "SELECT binding_json FROM qualifications WHERE connection=?1 AND recipe_id=?2",
            params![connection, recipe_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn save(tx: &CaptureTx<'_>, connection: &str, recipe_id: &str, json: &str) -> Result<()> {
    let count: u32 = tx
        .db()
        .query_row("SELECT count(*) FROM qualifications", [], |row| row.get(0))
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    if json.len() > MAX_BINDING_BYTES
        || (count >= MAX_QUALIFICATION_BINDINGS && lookup(tx, connection, recipe_id)?.is_none())
    {
        return Err(locate_error!(capacity()));
    }
    let charge =
        (json.len() as u64).checked_add(crate::outbox::CAPTURE_ACCOUNTING).ok_or_else(|| locate_error!(capacity()))?;
    tx.db().execute(
        "INSERT INTO qualifications VALUES(?1,?2,?3,?4)
         ON CONFLICT(connection,recipe_id) DO UPDATE SET binding_json=excluded.binding_json,charged_bytes=excluded.charged_bytes",
        params![connection, recipe_id, json, repository::bytes_to_sql(charge)?],
    ).map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(crate) fn issued(
    conn: &JournalRead<'_>,
    control: &ReadControl,
    budget: CompletedCaptureBudget,
) -> Result<(Vec<String>, u64)> {
    let mut select = conn.db()
                .prepare("SELECT length(CAST(binding_json AS BLOB)),binding_json FROM qualifications ORDER BY connection,recipe_id LIMIT ?1")
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut rows = select
        .query([MAX_QUALIFICATION_BINDINGS + 1])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut json = Vec::new();
    let mut bytes = 0u64;
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    {
        control.check()?;
        let signed_length: i64 =
            row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let length = u64::try_from(signed_length).map_err(|_| locate_error!(integrity()))?;
        if length > MAX_BINDING_BYTES as u64 || json.len() >= MAX_QUALIFICATION_BINDINGS as usize {
            return Err(locate_error!(integrity()));
        }
        bytes = bytes.checked_add(length).ok_or_else(|| locate_error!(capacity()))?;
        if bytes > budget.max_bytes || json.len() >= budget.max_rows as usize {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        json.push(
            row.get::<_, String>(1)
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
        );
    }
    Ok((json, bytes))
}

pub(crate) fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    let bytes: i64 = conn
        .db()
        .query_row("SELECT coalesce(sum(charged_bytes),0) FROM qualifications", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    repository::bytes_from_sql(bytes)
}
pub(crate) const SCHEMA: &str = "
CREATE TABLE qualifications(connection TEXT NOT NULL,recipe_id TEXT NOT NULL,binding_json TEXT NOT NULL,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),PRIMARY KEY(connection,recipe_id));
";
