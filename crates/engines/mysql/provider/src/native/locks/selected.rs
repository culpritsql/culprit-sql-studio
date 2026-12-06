//! One selected projection over the existing lock layouts/decoder. No sys TEMPTABLE or formatted-query work.
use crate::{
    connect::Flavor,
    native::{self, metadata::Metadata},
    read::QueryRead,
};
use culprit_model::Result;
pub(crate) use culprit_mysql_knowledge::lock_capture::{
    METADATA_INSTRUMENT_SQL, SelectedLockEdge as Edge, SelectedLockFamily as Family, decode_instrument_enabled,
    decode_selected_edge, selected_lock_query,
};
use mysql_async::Value;

pub(crate) struct Edges {
    pub edges: Vec<Edge>,
    pub limited: bool,
}

pub(crate) async fn instrumented<R: QueryRead>(reader: &mut R) -> Result<bool> {
    let row = native::one(reader, METADATA_INSTRUMENT_SQL, vec![]).await?;
    decode_instrument_enabled(&row)
}

pub(crate) async fn read<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    family: Family,
    waiter: u64,
    waiter_thread: u64,
    limit: usize,
) -> Result<Edges> {
    let sql = selected_lock_query(meta.connection.flavor, &meta.connection.version, family, limit + 1)?;
    let selector = match family {
        Family::Data if meta.connection.flavor == Flavor::Mariadb => waiter,
        Family::Data | Family::Metadata => waiter_thread,
    };
    let rows = reader.read(&sql, vec![Value::UInt(selector)], limit + 1).await?;
    if rows.len() > limit + 1 {
        return Err(native::invalid());
    }
    let limited = rows.len() > limit;
    let edges = rows
        .iter()
        .take(limit)
        .map(|row| decode_selected_edge(row, meta.connection.flavor, family))
        .collect::<Result<Vec<_>>>()?;
    Ok(Edges { edges, limited })
}
