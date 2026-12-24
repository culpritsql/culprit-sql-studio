//! Pin lifetimes belong to the domain that requested them. All changes join its transaction.
use super::{CaptureTx, JournalRead};
use culprit_model::Result;
use rusqlite::params;
use std::collections::BTreeSet;

/// Holds what a local result was made from until the archive has the result.
pub fn derived_owner(id: &str) -> String {
    format!("derived:{id}")
}

pub fn pin(tx: &CaptureTx<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.db()
        .execute(
            "INSERT INTO diagnostic_pins(owner,observation_id) VALUES(?1,?2)
         ON CONFLICT(owner,observation_id) DO NOTHING",
            params![owner, observation_id],
        )
        .map_err(failed_here!())?;
    Ok(())
}

/// A new reservation must not inherit an existing association, even for the same parent.
pub fn pin_new(tx: &CaptureTx<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.db()
        .execute("INSERT INTO diagnostic_pins(owner,observation_id) VALUES(?1,?2)", params![owner, observation_id])
        .map_err(failed_here!())?;
    Ok(())
}

pub fn transfer(tx: &CaptureTx<'_>, from: &str, to: &str) -> Result<()> {
    if from == to {
        return Ok(());
    }
    share(tx, from, to)?;
    unpin_owner(tx, from)
}

/// Afterwards both owners hold what the first one holds now.
pub(in crate::outbox) fn share(tx: &CaptureTx<'_>, from: &str, to: &str) -> Result<()> {
    tx.db()
        .execute(
            "INSERT INTO diagnostic_pins(owner,observation_id)
         SELECT ?1,observation_id FROM diagnostic_pins WHERE owner=?2
         ON CONFLICT(owner,observation_id) DO NOTHING",
            params![to, from],
        )
        .map_err(failed_here!())?;
    Ok(())
}

pub fn unpin_owner(tx: &CaptureTx<'_>, owner: &str) -> Result<()> {
    tx.db().execute("DELETE FROM diagnostic_pins WHERE owner=?1", [owner]).map_err(failed_here!())?;
    Ok(())
}

/// Releases everything that owners with this prefix hold.
pub(in crate::outbox) fn unpin_owners(tx: &CaptureTx<'_>, prefix: &str) -> Result<()> {
    tx.db()
        .execute("DELETE FROM diagnostic_pins WHERE substr(owner,1,length(?1))=?1", [prefix])
        .map_err(failed_here!())?;
    Ok(())
}

/// Releases one capture from every owner with this prefix.
pub(in crate::outbox) fn unpin_from(tx: &CaptureTx<'_>, prefix: &str, observation_id: &str) -> Result<()> {
    tx.db()
        .execute(
            "DELETE FROM diagnostic_pins WHERE substr(owner,1,length(?1))=?1 AND observation_id=?2",
            params![prefix, observation_id],
        )
        .map_err(failed_here!())?;
    Ok(())
}

pub(in crate::outbox) fn unpin_pair(tx: &CaptureTx<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.db()
        .execute("DELETE FROM diagnostic_pins WHERE owner=?1 AND observation_id=?2", params![owner, observation_id])
        .map_err(failed_here!())?;
    Ok(())
}

pub fn is_pinned(conn: &JournalRead<'_>, observation_id: &str) -> Result<bool> {
    conn.db()
        .query_row("SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE observation_id=?1)", [observation_id], |row| {
            row.get(0)
        })
        .map_err(failed_here!())
}

pub fn owns_pin(conn: &JournalRead<'_>, owner: &str, observation_id: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE owner=?1 AND observation_id=?2)",
            params![owner, observation_id],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}

pub fn targets(conn: &JournalRead<'_>, owner: &str, exclude: Option<&str>, limit: u32) -> Result<Vec<String>> {
    let mut query = conn
        .db()
        .prepare(
            "SELECT observation_id FROM diagnostic_pins WHERE owner=?1 AND (?2 IS NULL OR observation_id<>?2)
         ORDER BY observation_id LIMIT ?3",
        )
        .map_err(failed_here!())?;
    query
        .query_map(params![owner, exclude, limit], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

pub fn count_owners(conn: &JournalRead<'_>, prefix: &str) -> Result<u32> {
    conn.db()
        .query_row(
            "SELECT count(DISTINCT owner) FROM diagnostic_pins WHERE substr(owner,1,length(?1))=?1 COLLATE NOCASE",
            [prefix],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}

pub fn owners(conn: &JournalRead<'_>, prefix: &str, limit: u32) -> Result<Vec<String>> {
    let mut query = conn
        .db()
        .prepare(
            "SELECT DISTINCT owner FROM diagnostic_pins WHERE substr(owner,1,length(?1))=?1 COLLATE NOCASE
         ORDER BY owner LIMIT ?2",
        )
        .map_err(failed_here!())?;
    query
        .query_map(params![prefix, limit], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

pub(crate) fn pinned_ids(conn: &JournalRead<'_>) -> Result<BTreeSet<String>> {
    let mut query = conn.db().prepare("SELECT DISTINCT observation_id FROM diagnostic_pins").map_err(failed_here!())?;
    query
        .query_map([], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

#[cfg(test)]
mod tests {
    use super::super::CORE_SCHEMA;
    use super::*;
    #[test]
    fn pin_transfer_merges_overlaps_without_losing_independent_owners_on_rollback() {
        let mut connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(CORE_SCHEMA).unwrap();
        {
            let tx = connection.transaction().unwrap();
            let pins = CaptureTx::new(&tx);
            pin_new(&pins, "from", "first").unwrap();
            pin_new(&pins, "from", "second").unwrap();
            pin_new(&pins, "to", "second").unwrap();
            pin_new(&pins, "to", "third").unwrap();
            pin_new(&pins, "independent", "first").unwrap();
            tx.commit().unwrap();
        }
        let transfer_pins = |connection: &mut rusqlite::Connection| -> Result<()> {
            let tx = connection.transaction().unwrap();
            transfer(&CaptureTx::new(&tx), "from", "to")?;
            tx.commit().unwrap();
            Ok(())
        };
        connection
            .execute_batch(
                "CREATE TRIGGER stop_release BEFORE DELETE ON diagnostic_pins WHEN OLD.owner='from'
             BEGIN SELECT RAISE(ABORT,'controlled-stop'); END",
            )
            .unwrap();
        assert!(transfer_pins(&mut connection).is_err());
        assert_eq!(targets(&JournalRead(&connection), "from", None, 4).unwrap(), ["first", "second"]);
        assert_eq!(targets(&JournalRead(&connection), "to", None, 4).unwrap(), ["second", "third"]);
        connection.execute_batch("DROP TRIGGER stop_release").unwrap();
        transfer_pins(&mut connection).unwrap();
        assert!(targets(&JournalRead(&connection), "from", None, 1).unwrap().is_empty());
        assert_eq!(targets(&JournalRead(&connection), "to", None, 4).unwrap(), ["first", "second", "third"]);
        assert_eq!(targets(&JournalRead(&connection), "to", Some("first"), 1).unwrap(), ["second"]);
        assert!(owns_pin(&JournalRead(&connection), "independent", "first").unwrap());
    }
}
