//! Selector-only cache observations use one source owner, frozen paging and the shared final binding proof.
use crate::{
    SourceReadMetrics,
    cache_entry_memory::{self, Point},
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadSession, invalid_data},
    relational_inputs::Bindings,
};
use culprit_model::{ObservationBounds, Result};
use culprit_mssql_knowledge::plan_cache::memory::{CacheEntryFrame, CacheEntryMemoryFocus};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, crate::cache_entry_memory::bounded_budget(requested))
}
pub type CacheEntryCapture = Box<dyn NativeFrozenCapture<Frame = CacheEntryFrame, Work = SourceReadMetrics>>;

struct EntryReader<R: NativeRead> {
    reader: R,
    host: String,
    port: u16,
    focus: CacheEntryMemoryFocus,
    budget: CollectionBudget,
    before: Option<Context>,
    point: Option<Point>,
    bindings: Bindings,
}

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
    cache_entry_memory::validate(&focus, &budget)?;
    Ok(Box::new(EntryReader {
        reader,
        host,
        port,
        focus,
        budget,
        before: None,
        point: None,
        bindings: Bindings::default(),
    }))
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for EntryReader<R> {
    type Frame = CacheEntryFrame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<CacheEntryFrame> {
        let before = Context::read(&mut self.reader, &self.host, self.port).await?;
        before.require_azure_primary()?;
        if !before.is_qualified()
            || culprit_protocol::database_resource_id(&before.activity.database)?
                != self.focus.context.target.telemetry_id()?
            || before.source_partition()? != self.focus.context.partition
            || self.focus.context.database_writable.is_some_and(|role| before.activity.writable != Some(role))
            || self.focus.statements.iter().any(|statement| statement.database_id != before.database_id)
            || ObservationBounds::new(&self.focus.context.observed_until, &before.activity.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let point = cache_entry_memory::read(&mut self.reader, &self.focus, &self.budget).await?;
        if ObservationBounds::new(&before.activity.at, &point.at).is_none()
            || ObservationBounds::new(&self.focus.context.observed_until, &point.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        for entry in &point.entries {
            for statement in &entry.statements {
                if !self.bindings.admit(&statement.context)? {
                    return Err(CollectionStop::RowLimit.error());
                }
            }
        }
        let frame = CacheEntryFrame {
            focus: self.focus.clone(),
            target: before.activity.database.clone().into(),
            partition: before.source_partition()?,
            at: point.at.clone(),
            entries: point.entries.clone(),
        };
        self.point = Some(point);
        self.before = Some(before);
        Ok(frame)
    }

    async fn verify(&mut self) -> Result<bool> {
        let original = self.point.as_ref().ok_or_else(invalid_data)?;
        let current = cache_entry_memory::read(&mut self.reader, &self.focus, &self.budget).await?;
        if !cache_entry_memory::same_bindings(original, &current)
            || ObservationBounds::new(&original.at, &current.at).is_none()
        {
            return Ok(false);
        }
        self.bindings.require_verified(&mut self.reader).await?;
        let before = self.before.as_ref().ok_or_else(invalid_data)?;
        let after = before.recheck(&mut self.reader, &self.host, self.port).await?;
        match before.completed(&after) {
            Ok(context) => Ok(context.has_qualified_local_owner()
                && ObservationBounds::new(&current.at, &context.observed_until).is_some()),
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn query_count(&self) -> u32 {
        self.reader.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.reader.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}

#[cfg(test)]
mod tests;
