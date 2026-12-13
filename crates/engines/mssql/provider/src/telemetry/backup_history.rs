//! Open and settle the bounded SQL Server backup-history read on its held native session.
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, ReadSession},
};
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::backup_history::MAX_ROWS;
use culprit_mssql_knowledge::backup_history::{
    BackupHistoryFrame,
    reads::{self, Capture},
};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, reads::bounded_budget(requested))
}
pub type BackupHistoryCapture = Box<dyn NativeFrozenCapture<Frame = BackupHistoryFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<BackupHistoryCapture> {
    let budget = bounded_budget(budget);
    budget.validate()?;
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(Box::new(FrozenReader::bind(io, Capture::new(host, port, budget.max_snapshot_rows))))
}

#[cfg(test)]
mod tests;
