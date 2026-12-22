use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::subject::observation::PointCapture;
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
mod tuning;
use culprit_mssql_knowledge::query_store::{
    reads::points::QueryPlanRequest,
    snapshot::{QueryPlanFrame, QueryPlanPoint},
};
pub use tuning::bounded_budget as tuning_budget;

pub type QueryPlanCapture = Box<dyn NativeFrozenCapture<Frame = QueryPlanFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    point: QueryPlanPoint,
    budget: &CollectionBudget,
    profile: Option<culprit_read::NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<QueryPlanCapture> {
    let bounded = match point {
        QueryPlanPoint::Tuning => tuning_budget(budget),
        QueryPlanPoint::CacheSummary => super::streamed::catalog_budget(budget),
    };
    let limit = bounded.max_snapshot_rows;
    let io = ReadSession::bounded_collection(pool, budget, bounded, profile)?;
    Ok(from_reader(io, point, limit, host, port))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: QueryPlanPoint,
    max_rows: u32,
    host: String,
    port: u16,
) -> QueryPlanCapture {
    let request = QueryPlanRequest::new(point, max_rows);
    Box::new(FrozenReader::bind(io, PointCapture::new(request, host, port)))
}
#[cfg(test)]
mod tests;
