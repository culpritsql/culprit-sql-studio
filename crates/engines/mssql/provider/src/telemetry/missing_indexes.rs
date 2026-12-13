use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::{
    missing_indexes::MissingIndexFrame, reads::missing_indexes::capture::Recommendations,
};
use culprit_mssql_knowledge::subject::observation::PointCapture;
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type MissingIndexCapture = Box<dyn NativeFrozenCapture<Frame = MissingIndexFrame, Work = SourceReadMetrics>>;
pub(crate) fn open(pool: Arc<Pool>, budget: &CollectionBudget, host: String, port: u16) -> Result<MissingIndexCapture> {
    let budget = super::streamed::catalog_budget(budget);
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(from_reader(io, &budget, host, port))
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> MissingIndexCapture {
    let request = Recommendations::new(budget.max_snapshot_rows);
    Box::new(FrozenReader::bind(io, PointCapture::new(request, host, port)))
}
