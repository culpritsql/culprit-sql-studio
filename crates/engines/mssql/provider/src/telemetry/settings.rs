use crate::activity::ActivityApproval;
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::{
    reads::settings::capture::Capture,
    settings::{SettingsFrame, bounded_budget},
};
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type SettingsCapture = Box<dyn NativeFrozenCapture<Frame = SettingsFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<SettingsCapture> {
    let budget = bounded_budget(requested);
    let guard = profile.as_ref().map(|approval| approval.guard().clone());
    let io = ReadSession::bounded_collection(pool, requested, budget.clone(), guard)?;
    Ok(from_reader(io, host, port, &budget, profile))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    host: String,
    port: u16,
    budget: &CollectionBudget,
    profile: Option<ActivityApproval>,
) -> SettingsCapture {
    let capture = Capture::new(host, port, budget, profile.as_ref().map(ActivityApproval::binding));
    Box::new(FrozenReader::bind(io, capture))
}
