//! One selected projection over the existing lock layouts/decoder. No sys TEMPTABLE or formatted-query work.
pub use crate::lock_capture::{
    METADATA_INSTRUMENT_SQL, RowLockList, SelectedLockEdge as Edge, SelectedLockFamily as Family,
    decode_instrument_enabled, decode_selected_edge, selected_lock_query,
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
}

pub async fn instrumented<R: QueryRead>(reader: &mut R) -> Result<bool> {
    let row = native::one(reader, METADATA_INSTRUMENT_SQL, vec![]).await?;
    decode_instrument_enabled(&row)
}

pub async fn read<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    family: Family,
    waiter: u64,
    waiter_thread: u64,
    limit: usize,
) -> Result<Edges> {
    let (flavor, version) = (meta.connection.flavor, &meta.connection.version);
    let sql = selected_lock_query(flavor, version, family, limit + 1)?;
    let list = RowLockList::of(flavor, version);
    let selector = match family {
        Family::Data => list.waiter(waiter, waiter_thread),
        Family::Metadata => waiter_thread,
    };
    let rows = reader.read(&sql, vec![Value::UInt(selector)], limit + 1).await?;
    if rows.len() > limit + 1 {
        return Err(native::invalid());
    }
    let limited = rows.len() > limit;
    let edges =
        rows.iter().take(limit).map(|row| decode_selected_edge(row, list, family)).collect::<Result<Vec<_>>>()?;
    Ok(Edges { edges, limited })
}
