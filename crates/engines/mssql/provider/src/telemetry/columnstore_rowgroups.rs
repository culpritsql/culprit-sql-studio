//! Explicit selected catalog capture, using the shared native owner and existing frozen paging/close lifecycle.
use super::native_clock;
use crate::{
    columnstore_rowgroups as native,
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadError, ReadSession, invalid_data},
};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result};
use culprit_mssql_knowledge::columnstore_rowgroups::{ColumnstoreFrame, MssqlColumnstoreTarget};
use culprit_mssql_knowledge::{
    SqlServerVersion,
    columnstore_rowgroups::{self, ColumnstoreTargetProbe, ColumnstoreWitness, MAX_ROWS as MAX_COLUMNSTORE_ROWGROUPS},
    declared_read::ReadRoute,
    read_contract,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

const MAX_READER_QUERIES: u32 = 11;
const MAX_QUERIES: u32 = MAX_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_COLUMNSTORE_ROWGROUPS),
        page_rows: requested.page_rows.min(32),
        page_bytes: requested.page_bytes.min(64 * 1024),
        total_bytes: requested.total_bytes.min(512 * 1024),
        max_pages: requested.max_pages.min(128),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}
pub type ColumnstoreCapture = Box<dyn NativeFrozenCapture<Frame = ColumnstoreFrame, Work = crate::SourceReadMetrics>>;
struct RowgroupReader<R> {
    io: R,
    host: String,
    port: u16,
    target: MssqlColumnstoreTarget,
    limit: u32,
    original: Option<(Context, ColumnstoreTargetProbe, ColumnstoreWitness, String)>,
}
pub(crate) fn open(
    pool: Arc<Pool>,
    target: MssqlColumnstoreTarget,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ColumnstoreCapture> {
    let bounded = bounded_budget(budget);
    let io = ReadSession::collection(pool, bounded.clone())?;
    Ok(from_reader(io, target, bounded.max_snapshot_rows, host, port))
}
fn from_reader<R: NativeRead + 'static>(
    io: R,
    target: MssqlColumnstoreTarget,
    limit: u32,
    host: String,
    port: u16,
) -> ColumnstoreCapture {
    Box::new(RowgroupReader { io, host, port, target, limit, original: None })
}
fn version(context: &Context) -> SqlServerVersion {
    SqlServerVersion {
        edition: u32::try_from(context.activity.edition).unwrap_or_default(),
        major: context.activity.major,
    }
}

fn require_owner(context: &Context, target: &MssqlColumnstoreTarget) -> Result<()> {
    if !columnstore_rowgroups::available(version(context), ReadRoute::Selected) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !context.is_qualified()
        || !context.source_partition()?.is_qualified()
        || context.connection_generation().is_none_or(|generation| generation == 0)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if context.database_id != target.table.database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
fn acquire_context(owner: &Context, until: String) -> Result<NativeReadContext> {
    Ok(NativeReadContext {
        target: owner.activity.database.clone().into(),
        partition: owner.source_partition()?,
        observed_from: owner.activity.at.clone(),
        observed_until: until,
        database_writable: owner.activity.writable,
    })
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for RowgroupReader<R> {
    type Frame = ColumnstoreFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<ColumnstoreFrame> {
        let before = Context::read(&mut self.io, &self.host, self.port).await?;
        require_owner(&before, &self.target)?;
        let selected = native::target(&mut self.io, &self.target).await?;
        let selected_target = self.target.with_schema(selected.target.schema.clone())?;
        let initial_context = acquire_context(&before, selected.observed_at.to_string())?;
        ColumnstoreWitness::bind(
            version(&before),
            read_contract::context(&initial_context)?,
            before.database_id,
            &selected_target,
            selected.clone(),
        )?;
        if before.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::admit_resources(&mut self.io).await
        } else {
            crate::resources::admit_instance_resources(&mut self.io).await
        }
        .map_err(ReadError::into_error)?;
        let limit = self.limit;
        let points = native::read(&mut self.io, &self.target, selected.index_type, limit).await?;
        let (until, _) = native_clock::clock(&mut self.io).await?;
        let context = acquire_context(&before, until)?;
        let witness = ColumnstoreWitness::bind(
            version(&before),
            read_contract::context(&context)?,
            before.database_id,
            &selected_target,
            selected.clone(),
        )?;
        let bounds = ObservationBounds::new(selected.observed_at.as_str(), &context.observed_until)
            .ok_or_else(|| CollectionStop::SourceChanged.error())?;
        if points.iter().any(|row| !bounds.contains(row.observed_at.as_str())) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let retained = witness.retained_prefix(&points, limit)?.len();
        let complete = retained == points.len();
        let rows = points
            .into_iter()
            .take(retained)
            .map(|point| witness.original_row(point, &self.target))
            .collect::<Result<Vec<_>>>()?;
        let index_type = selected.index_type;
        self.original = Some((before, selected, witness, context.observed_until.clone()));
        Ok(ColumnstoreFrame { context, target: self.target.clone(), index_type, rows, complete })
    }
    async fn verify(&mut self) -> Result<bool> {
        let (before, selected, witness, until) = self.original.as_ref().ok_or_else(invalid_data)?;
        let final_target = native::target(&mut self.io, &self.target).await?;
        if final_target.index_type != selected.index_type
            || final_target.target != selected.target
            || ObservationBounds::new(until, final_target.observed_at.as_str()).is_none()
        {
            return Ok(false);
        }
        let after = before.recheck(&mut self.io, &self.host, self.port).await?;
        require_owner(&after, &self.target)?;
        if !before.same_source(&after) || before.database_wide != after.database_wide {
            return Ok(false);
        }
        let Ok(completed) = before.completed(&after) else {
            return Ok(false);
        };
        Ok(witness.recheck(&final_target, &read_contract::context(&completed)?, version(&after)).is_ok())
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
