//! Manual selected runtime capture, owned by the existing native reader and FrozenSource paging/close lifecycle.
use super::native_clock;
use crate::{
    conn::Pool,
    full_text_populations as native,
    local_source::Context,
    read::{NativeRead, ReadError, ReadSession, invalid_data},
};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result};
use culprit_mssql_knowledge::operations::full_text_populations::{
    FullTextPopulationFrame, MssqlFullTextPopulationTarget,
};
use culprit_mssql_knowledge::operations::full_text_populations::{FullTextPopulationOrigin, MAX_FULL_TEXT_POPULATIONS};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

// Original/final local authority3+3, selected runtime1, admission1, clock1, target recheck1 and owned setup1.
const MAX_QUERIES: u32 = 12;
const NATIVE_STATUS_MAJOR: u32 = 11;
const SERVER_PERFORMANCE_STATE_MAJOR: u32 = 16;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_FULL_TEXT_POPULATIONS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(64 * 1024),
        total_bytes: requested.total_bytes.min(256 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}
// A fresh held session's SET batch consumes the same caller allowance. Reused sessions do not renew it.
#[cfg(test)]
fn reader_budget(requested: &CollectionBudget) -> Result<CollectionBudget> {
    ReadSession::budget_after_setup(bounded_budget(requested))
}
pub type FullTextPopulationCapture =
    Box<dyn NativeFrozenCapture<Frame = FullTextPopulationFrame, Work = crate::SourceReadMetrics>>;
struct PopulationReader<R> {
    io: R,
    host: String,
    port: u16,
    target: MssqlFullTextPopulationTarget,
    limit: u32,
    original: Option<(Context, String)>,
}
pub(crate) fn open(
    pool: Arc<Pool>,
    target: MssqlFullTextPopulationTarget,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<FullTextPopulationCapture> {
    let bounded = bounded_budget(budget);
    let io = ReadSession::collection(pool, bounded.clone())?;
    Ok(from_reader(io, target, bounded.max_snapshot_rows, host, port))
}
fn from_reader<R: NativeRead + 'static>(
    io: R,
    target: MssqlFullTextPopulationTarget,
    limit: u32,
    host: String,
    port: u16,
) -> FullTextPopulationCapture {
    Box::new(PopulationReader { io, host, port, target, limit, original: None })
}
fn require_owner(context: &Context, target: &MssqlFullTextPopulationTarget) -> Result<native::StatePermission> {
    let azure = context.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE;
    if context.activity.major < NATIVE_STATUS_MAJOR
        || !(azure || crate::instance::supports_profile(context.activity.edition, context.activity.major))
    {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !context.is_qualified()
        || !context.source_partition()?.is_qualified()
        || context.connection_generation().is_none_or(|value| value == 0)
        || context.activity.writable.is_none()
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if context.database_id != target.table.database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(if context.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
        native::StatePermission::AzureDatabase
    } else if context.activity.major >= SERVER_PERFORMANCE_STATE_MAJOR {
        native::StatePermission::ServerPerformanceState
    } else {
        native::StatePermission::ServerState
    })
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for PopulationReader<R> {
    type Frame = FullTextPopulationFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<FullTextPopulationFrame> {
        let before = Context::read(&mut self.io, &self.host, self.port).await?;
        let permission = require_owner(&before, &self.target)?;
        if before.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::admit_resources(&mut self.io).await
        } else {
            crate::resources::admit_instance_resources(&mut self.io).await
        }
        .map_err(ReadError::into_error)?;
        let read = native::read(&mut self.io, &self.target, self.limit, permission).await?;
        let (until, _) = native_clock::clock(&mut self.io).await?;
        let bounds =
            ObservationBounds::new(&before.activity.at, &until).ok_or_else(|| CollectionStop::SourceChanged.error())?;
        if !bounds.contains(&read.point.metadata.observed_at) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: before.activity.database.clone().into(),
            partition: before.source_partition()?,
            observed_from: before.activity.at.clone(),
            observed_until: until,
            database_writable: before.activity.writable,
        };
        let origin =
            FullTextPopulationOrigin { metadata: read.point.metadata.clone(), context, target: self.target.clone() };
        let coverage = read.coverage.clone();
        let rows = read.observations(&origin.context, &origin.target)?;
        self.original = Some((before, origin.context.observed_until.clone()));
        Ok(FullTextPopulationFrame { origin, coverage, rows })
    }
    async fn verify(&mut self) -> Result<bool> {
        let (before, until) = self.original.as_ref().ok_or_else(invalid_data)?;
        let target = native::target(&mut self.io, &self.target).await?;
        if ObservationBounds::new(until, &target.metadata.observed_at).is_none() {
            return Ok(false);
        }
        let after = before.recheck(&mut self.io, &self.host, self.port).await?;
        require_owner(&after, &self.target)?;
        Ok(before.same_source(&after)
            && before.database_wide == after.database_wide
            && before.completed(&after).is_ok()
            && ObservationBounds::new(&target.metadata.observed_at, &after.activity.at).is_some())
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
