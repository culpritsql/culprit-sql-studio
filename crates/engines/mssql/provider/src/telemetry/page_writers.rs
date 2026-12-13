//! Keep the page observation on its acquired session.
use crate::SourceReadMetrics;
use crate::activity::ActivityReader;
use crate::conn::Pool;
use crate::read::NativeRead;
use culprit_model::Result;
use culprit_mssql_knowledge::activity::reads::held::telemetry::pages;
use culprit_mssql_knowledge::request_work::page_waits::writers::{WriterLookup, WriterRead, WriterWireSize};
use culprit_protocol::CollectionBudget;
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub type PageWriterCapture = Box<dyn NativeFrozenCapture<Frame = WriterRead, Work = SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: WriterLookup,
    budget: &CollectionBudget,
    wire_size: WriterWireSize,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<PageWriterCapture> {
    let bounded = super::page_waits::writer_budget(budget);
    let reader = super::held::open(pool, budget, bounded, host, port, profile)?;
    Ok(from_reader(reader, lookup, wire_size))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    lookup: WriterLookup,
    wire_size: WriterWireSize,
) -> PageWriterCapture {
    Box::new(super::held::Reader::new(reader, pages::WriterRequest { lookup, wire_size }))
}
