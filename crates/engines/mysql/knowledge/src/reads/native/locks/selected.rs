//! One selected projection over the existing lock layouts/decoder. No sys TEMPTABLE or formatted-query work.
pub use crate::lock_capture::{
    InFront, METADATA_INSTRUMENT_SQL, Proof, SelectedLockEdge as Edge, SelectedLockFamily as Family,
    decode_instrument_enabled, decode_selected_edge, proofs, selected_lock_query,
};
use crate::reads::session::Value;
use crate::{
    reads::native::{self, metadata::Metadata},
    reads::session::QueryRead,
};
use culprit_model::Result;

pub struct Edges {
    pub edges: Vec<Edge>,
    pub limited: bool,
    /// Whether the list has a lock that somebody waits for, and not who has it.
    pub unnamed: bool,
}

pub async fn instrumented<R: QueryRead>(reader: &mut R) -> Result<bool> {
    let row = native::one(reader, METADATA_INSTRUMENT_SQL, vec![]).await?;
    decode_instrument_enabled(&row)
}

/// Who has the row for which this session waits.
pub async fn rows<R: QueryRead>(reader: &mut R, meta: &Metadata, waiter: u64, limit: usize) -> Result<Edges> {
    read(reader, meta, Family::Data, &[waiter], limit).await
}

/// Who is in front of these threads that wait for a metadata lock.
pub async fn metadata<R: QueryRead>(reader: &mut R, meta: &Metadata, threads: &[u64], limit: usize) -> Result<Edges> {
    read(reader, meta, Family::Metadata { waiters: threads.len() }, threads, limit).await
}

async fn read<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    family: Family,
    selectors: &[u64],
    limit: usize,
) -> Result<Edges> {
    let (flavor, version) = (meta.connection.flavor, &meta.connection.version);
    let sql = selected_lock_query(flavor, version, family, limit + 1)?;
    let rows = reader.read(&sql, selectors.iter().copied().map(Value::UInt).collect(), limit + 1).await?;
    if rows.len() > limit + 1 {
        return Err(native::invalid());
    }
    let limited = rows.len() > limit;
    let named = rows
        .iter()
        .take(limit)
        .map(|row| decode_selected_edge(row, flavor, version, family))
        .collect::<Result<Vec<_>>>()?;
    let unnamed = named.iter().any(Option::is_none);
    Ok(Edges { edges: named.into_iter().flatten().collect(), limited, unnamed })
}
