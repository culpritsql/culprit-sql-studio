//! Open a single bounded stream and settle its native work after the declaration verifies the owner.
use crate::{
    conn::Pool,
    read::{NativeStreamRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    plan_cache::reads::capture::CacheCapture as CacheDeclaration,
    plan_capture::cache::{CacheFocus, CacheHeader, CacheRead, CacheRow},
};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativePagedCapture, NativeProfileGuard};
use std::{convert::Infallible, sync::Arc};
pub type CacheCapture = Box<
    dyn NativePagedCapture<Header = CacheHeader, Row = CacheRow, Settings = Infallible, Work = crate::SourceReadMetrics>,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    read: CacheRead,
    budget: &CollectionBudget,
    focus: Option<CacheFocus>,
    profile: Option<NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<CacheCapture> {
    if read != CacheRead::RetainedPlans && (focus.is_some() || profile.is_some()) {
        return Err(invalid_data());
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(guard) = profile {
        io = io.with_profile(guard);
    }
    Ok(from_reader(io, read, budget, focus, host, port))
}
pub(super) fn from_reader(
    io: impl NativeStreamRead + 'static,
    read: CacheRead,
    budget: &CollectionBudget,
    focus: Option<CacheFocus>,
    host: String,
    port: u16,
) -> CacheCapture {
    use culprit_mssql_knowledge::plan_cache::reads::capture::{
        cached_definitions::CachedDefinitions, cached_runtime::CachedRuntime, grants::Grants,
        retained_definitions::RetainedPlans,
    };
    macro_rules! reader {
        ($recipe:expr) => {
            Box::new(super::StreamReader::bind(io, CacheDeclaration::new($recipe, budget.clone(), focus, host, port)))
        };
    }
    match read {
        CacheRead::StatementGrants => reader!(Grants),
        CacheRead::Runtime => reader!(CachedRuntime),
        CacheRead::Definitions => reader!(CachedDefinitions),
        CacheRead::RetainedPlans => reader!(RetainedPlans),
    }
}
