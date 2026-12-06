//! The explicitly selected local-memory profile delegates lifecycle and paging to FrozenSource.
use super::native_clock;
use crate::{
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadError, ReadSession, invalid_data},
    table_memory as native,
};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result};
use culprit_mssql_knowledge::operations::table_memory::{TableMemoryFrame, TableMemoryOrigin};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

// Context3 + target1 + pressure1 + DMV/frame1 + clock1 + final target1/Context3 = 11 reads.
// The held session's single SET batch is separately reserved, never a renewed source allowance.
const MAX_QUERIES: u32 = 12;
const MAX_BYTES: u32 = 64 * 1024;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(1),
        page_rows: requested.page_rows.min(1),
        page_bytes: requested.page_bytes.min(MAX_BYTES),
        total_bytes: requested.total_bytes.min(MAX_BYTES),
        max_pages: requested.max_pages.min(1),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}
#[cfg(test)]
fn reader_budget(requested: &CollectionBudget) -> Result<CollectionBudget> {
    ReadSession::budget_after_setup(bounded_budget(requested))
}
pub type TableMemoryCapture = Box<dyn NativeFrozenCapture<Frame = TableMemoryFrame, Work = crate::SourceReadMetrics>>;

struct TableMemoryReader<R> {
    io: R,
    host: String,
    port: u16,
    target: MssqlObjectIdentity,
    original: Option<(Context, native::TargetPoint, String)>,
}

pub(crate) fn open(
    pool: Arc<Pool>,
    target: MssqlObjectIdentity,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<TableMemoryCapture> {
    let io = ReadSession::collection(pool, bounded_budget(budget))?;
    Ok(from_reader(io, target, host, port))
}

fn from_reader<R: NativeRead + 'static>(
    io: R,
    target: MssqlObjectIdentity,
    host: String,
    port: u16,
) -> TableMemoryCapture {
    Box::new(TableMemoryReader { io, host, port, target, original: None })
}
fn require_owner(owner: &Context, target: &MssqlObjectIdentity) -> Result<()> {
    if !matches!((owner.activity.edition, owner.activity.major), (5 | 8, _) | (2..=4, 16..)) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !owner.is_qualified()
        || !owner.source_partition()?.is_qualified()
        || owner.connection_generation().is_none_or(|generation| generation == 0)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if owner.database_id != target.database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for TableMemoryReader<R> {
    type Frame = TableMemoryFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<TableMemoryFrame> {
        let before = Context::read(&mut self.io, &self.host, self.port).await?;
        require_owner(&before, &self.target)?;
        let permission = native::permission(before.activity.major);
        let mut selected = native::target(&mut self.io, &self.target, permission).await?;
        if selected.writable() != before.activity.writable.ok_or_else(invalid_data)?
            || ObservationBounds::new(&before.activity.at, &selected.metadata.observed_at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let point = if selected.metadata.available() {
            if before.activity.edition == 5 {
                crate::resources::admit_resources(&mut self.io).await
            } else {
                crate::resources::admit_instance_resources(&mut self.io).await
            }
            .map_err(ReadError::into_error)?;
            let read = native::read(&mut self.io, &self.target, &selected, permission).await?;
            selected = read.selected;
            read.point
        } else {
            None
        };
        let (until, _) = native_clock::clock(&mut self.io).await?;
        if ObservationBounds::new(&selected.metadata.observed_at, &until).is_none()
            || before.connection_generation() != self.io.connection_generation()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: before.activity.database.clone().into(),
            partition: before.source_partition()?,
            observed_from: before.activity.at.clone(),
            observed_until: until,
            database_writable: before.activity.writable,
        };
        let origin = TableMemoryOrigin { context, target: self.target.clone(), metadata: selected.metadata.clone() };
        self.original = Some((before, selected, origin.context.observed_until.clone()));
        Ok(TableMemoryFrame { origin, point })
    }
    async fn verify(&mut self) -> Result<bool> {
        let (before, selected, until) = self.original.as_ref().ok_or_else(invalid_data)?;
        let after_target =
            native::target(&mut self.io, &self.target, native::permission(before.activity.major)).await?;
        if !selected.same_object_state(&after_target)
            || ObservationBounds::new(until, &after_target.metadata.observed_at).is_none()
        {
            return Ok(false);
        }
        let after = before.recheck(&mut self.io, &self.host, self.port).await?;
        require_owner(&after, &self.target)?;
        Ok(before.same_source(&after)
            && before.completed(&after).is_ok()
            && ObservationBounds::new(&after_target.metadata.observed_at, &after.activity.at).is_some())
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_tests;
