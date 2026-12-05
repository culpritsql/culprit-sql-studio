//! Keep the selected read's file identity and transaction through the owner's final clock.

use crate::{
    file::FileIdentity,
    native::{self, CatalogReader},
};
use culprit_core::{
    Result,
    facts::sqlite::selected::{bind_rows, snapshot_dataset},
    read_adapter::SnapshotScope,
    telemetry::*,
};
use culprit_model::Counter;
use culprit_sqlite_knowledge::{
    reads::{self, FileDataset},
    selected,
};
use rusqlite::Connection;
use std::path::Path;

pub(crate) struct Captured {
    pub(crate) identity: FileIdentity,
    pub(crate) description: CollectionDescription,
    pub(crate) records: Vec<TelemetryRecord>,
    pub(crate) until: String,
    pub(crate) scope: SnapshotScope,
}

pub(crate) fn capture(
    conn: &mut Connection,
    path: &Path,
    identity: FileIdentity,
    dataset: FileDataset,
    budget: &CollectionBudget,
    accounting: crate::read::FileAccounting,
) -> Result<Captured> {
    let declaration = reads::selected_read(dataset).ok_or_else(native::invalid)?;
    let source = declaration.source;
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
        Ok::<_, culprit_core::Error>(captured)
    })();
    let rollback =
        accounting.cleanup("ROLLBACK", &Default::default(), || tx.rollback().map_err(|error| crate::map_error(&error)));
    let captured = result?;
    rollback?;
    Ok(Captured {
        description: CollectionDescription {
            partition: SourcePartition::Target,
            target: identity.database.clone().into(),
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: snapshot_dataset(dataset).ok_or_else(native::invalid)?,
                observed_from: captured.from.as_str().into(),
                sources: vec![source.into()],
            }),
        },
        identity,
        records: bind_rows(captured.rows)?,
        until: captured.until.as_str().into(),
        scope: if captured.applicable {
            SnapshotScope::Available { source: source.into(), complete: true, error_code: None }
        } else {
            SnapshotScope::NotApplicable { source: source.into() }
        },
    })
}
