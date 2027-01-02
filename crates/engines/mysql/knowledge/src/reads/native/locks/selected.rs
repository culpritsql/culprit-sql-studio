//! One selected projection over the existing lock layouts/decoder. No sys TEMPTABLE or formatted-query work.
pub use crate::lock_capture::{
    InFront, METADATA_INSTRUMENT_SQL, Proof, SelectedLockEdge as Edge, SelectedLockFamily as Family,
    decode_instrument_enabled, decode_selected_edge, has_edge, proofs, selected_lock_query,
};
use crate::reads::session::{Rec, Value};
use crate::{
    application_locks::{AwaitedLock, in_front_query},
    innodb_transactions::gaps::ListGap,
    reads::native::{self, activity::payload, metadata::Metadata},
    reads::session::QueryRead,
};
use culprit_model::{GrammarProfile, Result};
use std::collections::BTreeSet;

/// The server keeps the first 1,024 bytes of a statement unless somebody raised that.
const MAX_STATEMENT_BYTES: usize = 8 * 1024;

#[derive(Default)]
pub struct Edges {
    pub edges: Vec<Edge>,
    pub limited: bool,
    /// Whether the list has a lock that somebody waits for, and not who has it.
    pub unnamed: bool,
    /// Whether the session waits for a row, whoever has it.
    pub has_row_wait: bool,
    /// Whether InnoDB's list of the transactions lacks some of them.
    pub gap: Option<ListGap>,
    /// How many transactions that are in front of the session have no edge here, because the answer has no room for them.
    pub left_out: u64,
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

/// Who has the lock for which each of these threads waits in `GET_LOCK()`, on a server that doesn't list these locks. A
/// thread whose statement doesn't say the name of its lock isn't in the answer.
pub async fn by_name<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    threads: &[u64],
    grammar: &GrammarProfile,
) -> Result<Edges> {
    let parameters = [MAX_STATEMENT_BYTES as u64].iter().chain(threads).copied().map(Value::UInt).collect();
    let texts = reader
        .read(&payload::texts_query(meta.connection.flavor, threads.len())?, parameters, threads.len() + 1)
        .await?;
    let mut awaited = Vec::new();
    for text in &texts {
        let thread = native::integer(text, "thread_id")?;
        let text = payload::decode(text, MAX_STATEMENT_BYTES, grammar)?;
        // The missing end can ask for another lock.
        let whole = text.raw.filter(|_| !text.is_cut);
        awaited.extend(whole.and_then(|sql| AwaitedLock::of(&sql, grammar)).map(|lock| (thread, lock)));
    }
    if awaited.is_empty() {
        return Ok(Edges::default());
    }
    let parameters = awaited.iter().flat_map(|(thread, lock)| [Value::UInt(*thread), lock.name().into()]).collect();
    let rows = reader.read(&in_front_query(awaited.len())?, parameters, awaited.len()).await?;
    let family = Family::Metadata { waiters: awaited.len() };
    let mut edges = Vec::new();
    for row in &rows {
        let edge = decode_selected_edge(row, meta.connection.flavor, &meta.connection.version, family)?;
        edges.extend(edge.map(|mut edge| {
            if !awaited.iter().any(|(thread, lock)| *thread == edge.waiter_thread && lock.is_only_one) {
                edge.proof = Proof::OnlyCandidate;
            }
            edge
        }));
    }
    let unnamed = edges.len() < rows.len();
    Ok(Edges { edges, unnamed, ..Edges::default() })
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
    let (mut edges, mut unnamed, mut has_row_wait) = (Vec::new(), false, false);
    for row in rows.iter().take(limit) {
        if has_edge(row)? {
            let edge = decode_selected_edge(row, flavor, version, family)?;
            unnamed |= edge.is_none();
            has_row_wait |= matches!(family, Family::Data);
            edges.extend(edge);
        }
    }
    let gap = rows.first().map(ListGap::of).transpose()?.flatten();
    let left_out = match (rows.first(), family) {
        (Some(row), Family::Data) if limited => {
            transactions_ahead(row)?.map_or(0, |ahead| ahead - named(&edges).min(ahead))
        }
        _ => 0,
    };
    Ok(Edges { edges, limited, unnamed, has_row_wait, gap, left_out })
}

/// `None` if the server doesn't count them.
fn transactions_ahead(row: &Rec) -> Result<Option<u64>> {
    row.unsigned("transactions_ahead")
}

fn named(edges: &[Edge]) -> u64 {
    edges.iter().filter_map(|edge| edge.owner_transaction.as_deref()).collect::<BTreeSet<_>>().len() as u64
}
