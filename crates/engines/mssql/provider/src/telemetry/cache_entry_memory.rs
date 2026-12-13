//! Keep setup, profile enforcement and query accounting on the cache entry connection.
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::plan_cache::{
    memory::{CacheEntryFrame, CacheEntryMemoryFocus},
    reads::cache_entry_memory::capture::Capture,
};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::CACHE_ENTRY_MEMORY, requested)
}
pub type CacheEntryCapture = Box<dyn NativeFrozenCapture<Frame = CacheEntryFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    focus: CacheEntryMemoryFocus,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    guard: Option<NativeProfileGuard>,
) -> Result<CacheEntryCapture> {
    let bounded = bounded_budget(budget);
    if guard.is_some() && bounded != *budget {
        return Err(invalid_data());
    }
    let mut io = ReadSession::collection(pool, bounded.clone())?;
    if let Some(guard) = guard {
        io = io.with_profile(guard);
    }
    from_reader(io, focus, bounded, host, port)
}

fn from_reader<R: NativeRead + 'static>(
    reader: R,
    focus: CacheEntryMemoryFocus,
    budget: CollectionBudget,
    host: String,
    port: u16,
) -> Result<CacheEntryCapture> {
    Ok(Box::new(FrozenReader::bind(reader, Capture::new(focus, budget, host, port)?)))
}
#[cfg(test)]
mod tests;
