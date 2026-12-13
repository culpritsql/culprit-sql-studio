use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::resources::{
    pool::settings::{PoolSettingsFrame, bounded_budget},
    reads::history::pool::settings::capture::Capture,
};
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionSubject;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type PoolSettingsCapture = Box<dyn NativeFrozenCapture<Frame = PoolSettingsFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    requested: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<PoolSettingsCapture> {
    let budget = bounded_budget(requested);
    let io = ReadSession::collection(pool, budget.clone())?;
    from_reader(io, subject, &budget, host, port)
}

fn from_reader<R: NativeRead + 'static>(
    io: R,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<PoolSettingsCapture> {
    let capture = Capture::new(subject, budget.max_snapshot_rows, host, port)?;
    Ok(Box::new(FrozenReader::bind(io, capture)))
}
#[cfg(test)]
mod tests;
