//! Keep the selected read's file identity and transaction through the owner's final clock.

use crate::{
    file::FileIdentity,
    native::{self, CatalogReader},
};
use culprit_model::{Counter, Result};
use culprit_protocol::CollectionBudget;
use culprit_sqlite_knowledge::{reads::FileDataset, selected};
use rusqlite::Connection;
use std::path::Path;

pub(crate) struct Captured {
    pub(crate) identity: FileIdentity,
    pub(crate) selection: selected::Selection,
}

pub(crate) fn capture(
    conn: &mut Connection,
    path: &Path,
    identity: FileIdentity,
    dataset: FileDataset,
    budget: &CollectionBudget,
    accounting: crate::read::FileAccounting,
) -> Result<Captured> {
    identity.bound_to(conn, path)?;
    let tx = accounting.statement("BEGIN DEFERRED", &Default::default(), || {
        conn.transaction().map_err(|error| crate::map_error(&error))
    })?;
    let result = (|| {
        let mut reader = CatalogReader::new(&tx, budget, accounting.clone());
        let captured = selected::read(&mut reader, &identity.database, dataset, budget, || {
            native::wal_bytes(path).map(Counter::new)
        })?;
        identity.bound_to(&tx, path)?;
        Ok::<_, culprit_model::Error>(captured)
    })();
    let rollback =
        accounting.cleanup("ROLLBACK", &Default::default(), || tx.rollback().map_err(|error| crate::map_error(&error)));
    let captured = result?;
    rollback?;
    Ok(Captured { identity, selection: captured })
}
