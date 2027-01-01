//! A paged read from its first row to its last, for a caller that keeps all of it, such as a live scan. It sends what a
//! capture of the read sends, and it has the limits of one.
use crate::{NativePagedCapture, SnapshotPages, invalid_source};
use culprit_model::{Result, StateSourceCoverage};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, CollectionStop, PagedSnapshotDescription, SnapshotRecord,
};
use serde::Serialize;

pub struct WholeRead<R> {
    pub rows: Vec<R>,
    /// How each source of the read ended.
    pub sources: Vec<StateSourceCoverage>,
}

/// The caller closes the reader, also after an error.
pub async fn read_whole<Reader: NativePagedCapture, R: Serialize, D: Copy>(
    reader: &mut Reader,
    budget: &CollectionBudget,
    describe: fn(&Reader::Header) -> PagedSnapshotDescription<D>,
    record: fn(&Reader::Header, Reader::Row) -> Result<SnapshotRecord<R>>,
) -> Result<WholeRead<R>> {
    let header = reader.describe().await?;
    let declared = describe(&header);
    let mut pages = SnapshotPages::new(budget, &declared.sources)?;
    reader.begin().await?;
    let mut rows = Vec::new();
    loop {
        while pages.needs_batch() {
            let batch = reader.next_batch().await?;
            pages.admit(batch, |row| record(&header, row))?;
        }
        let CollectionReadFields::Page { records, next_cursor } = pages.next_page()? else {
            return Err(invalid_source());
        };
        rows.extend(records);
        if next_cursor.is_none() {
            break;
        }
    }
    let recheck = reader.recheck().await?;
    if !recheck.unchanged {
        return Err(CollectionStop::SourceChanged.error());
    }
    let read = pages.completion(&declared, recheck.observed_until, recheck.scopes)?;
    Ok(WholeRead { rows, sources: read.sources })
}
