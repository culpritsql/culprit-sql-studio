//! Pin lifetimes belong to the domain that requested them. All changes join its transaction.
use super::{Connection, Transaction, journal_failure, storage};
use culprit_model::{Result, locate_error};
use rusqlite::params;
use std::collections::BTreeSet;

pub(crate) fn pin(tx: &Transaction<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO diagnostic_pins(owner,observation_id) VALUES(?1,?2)
         ON CONFLICT(owner,observation_id) DO NOTHING",
        params![owner, observation_id],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

/// A new reservation must not inherit an existing association, even for the same parent.
pub(crate) fn pin_new(tx: &Transaction<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.execute("INSERT INTO diagnostic_pins(owner,observation_id) VALUES(?1,?2)", params![owner, observation_id])
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(crate) fn transfer(tx: &Transaction<'_>, from: &str, to: &str) -> Result<()> {
    if from == to {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO diagnostic_pins(owner,observation_id)
         SELECT ?1,observation_id FROM diagnostic_pins WHERE owner=?2
         ON CONFLICT(owner,observation_id) DO NOTHING",
        params![to, from],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    unpin_owner(tx, from)
}

pub(crate) fn unpin_owner(tx: &Transaction<'_>, owner: &str) -> Result<()> {
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [owner])
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(super) fn unpin_pair(tx: &Transaction<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1 AND observation_id=?2", params![owner, observation_id])
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(crate) fn is_pinned(conn: &Connection, observation_id: &str) -> Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE observation_id=?1)", [observation_id], |row| {
        row.get(0)
    })
    .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn owns_pin(conn: &Connection, owner: &str, observation_id: &str) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE owner=?1 AND observation_id=?2)",
        params![owner, observation_id],
        |row| row.get(0),
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn targets(conn: &Connection, owner: &str, exclude: Option<&str>, limit: u32) -> Result<Vec<String>> {
    let mut query = conn
        .prepare(
            "SELECT observation_id FROM diagnostic_pins WHERE owner=?1 AND (?2 IS NULL OR observation_id<>?2)
         ORDER BY observation_id LIMIT ?3",
        )
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    query
        .query_map(params![owner, exclude, limit], |row| row.get(0))
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn count_owners(conn: &Connection, prefix: &str) -> Result<u32> {
    conn.query_row(
        "SELECT count(DISTINCT owner) FROM diagnostic_pins WHERE substr(owner,1,length(?1))=?1 COLLATE NOCASE",
        [prefix],
        |row| row.get(0),
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn owners(conn: &Connection, prefix: &str, limit: u32) -> Result<Vec<String>> {
    let mut query = conn
        .prepare(
            "SELECT DISTINCT owner FROM diagnostic_pins WHERE substr(owner,1,length(?1))=?1 COLLATE NOCASE
         ORDER BY owner LIMIT ?2",
        )
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    query
        .query_map(params![prefix, limit], |row| row.get(0))
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn pinned_ids(conn: &Connection) -> Result<BTreeSet<String>> {
    let mut query = conn
        .prepare("SELECT DISTINCT observation_id FROM diagnostic_pins")
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    query
        .query_map([], |row| row.get(0))
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::repository::Journal;

    #[test]
    fn pin_transfer_merges_overlaps_without_losing_independent_owners_on_rollback() {
        let root = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(&root.path().join("journal"), "pin-transfer", Default::default()).unwrap();
        journal
            .with_tx(|tx| {
                pin_new(tx, "from", "first")?;
                pin_new(tx, "from", "second")?;
                pin_new(tx, "to", "second")?;
                pin_new(tx, "to", "third")?;
                pin_new(tx, "independent", "first")
            })
            .unwrap();
        journal
            .test_conn()
            .execute_batch(
                "CREATE TRIGGER stop_release BEFORE DELETE ON diagnostic_pins WHEN OLD.owner='from'
             BEGIN SELECT RAISE(ABORT,'controlled-stop'); END",
            )
            .unwrap();
        assert!(journal.with_tx(|tx| transfer(tx, "from", "to")).is_err());
        assert_eq!(targets(journal.test_conn(), "from", None, 4).unwrap(), ["first", "second"]);
        assert_eq!(targets(journal.test_conn(), "to", None, 4).unwrap(), ["second", "third"]);
        journal.test_conn().execute_batch("DROP TRIGGER stop_release").unwrap();
        journal.with_tx(|tx| transfer(tx, "from", "to")).unwrap();
        assert!(targets(journal.test_conn(), "from", None, 1).unwrap().is_empty());
        assert_eq!(targets(journal.test_conn(), "to", None, 4).unwrap(), ["first", "second", "third"]);
        assert_eq!(targets(journal.test_conn(), "to", Some("first"), 1).unwrap(), ["second"]);
        assert!(owns_pin(journal.test_conn(), "independent", "first").unwrap());
    }
}
