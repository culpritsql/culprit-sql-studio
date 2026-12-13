//! Keep the page observation on its acquired session.
use crate::SourceReadMetrics;
use crate::activity::ActivityReader;
use crate::conn::Pool;
use crate::read::NativeRead;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::reads::held::telemetry::pages;
use culprit_mssql_knowledge::request_work::page_waits::holders::{HolderLookup, HolderRead, HolderWireSize};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type PageHolderCapture = Box<dyn NativeFrozenCapture<Frame = HolderRead, Work = SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: HolderLookup,
    budget: &CollectionBudget,
    wire_size: HolderWireSize,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<PageHolderCapture> {
    let bounded = super::page_waits::holder_budget(budget);
    let reader = super::held::open(pool, budget, bounded, host, port, profile)?;
    Ok(from_reader(reader, lookup, wire_size))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    lookup: HolderLookup,
    wire_size: HolderWireSize,
) -> PageHolderCapture {
    Box::new(super::held::Reader::new(reader, pages::HolderRequest { lookup, wire_size }))
}
