//! One held SQL Server page-writer reader checks the original roster before publication.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions, page_targets::PageWaitGuard},
    conn::Pool,
    read::{NativeRead, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::page_waits::writers::{WriterLookup, WriterRead, WriterWireSize};
use culprit_protocol::{CollectionBudget, SourceShutdown};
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
    let options = ReadOptions { budget: super::page_waits::writer_budget(budget), identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *budget {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(from_reader(reader, lookup, wire_size))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    reader: ActivityReader<R>,
    lookup: WriterLookup,
    wire_size: WriterWireSize,
) -> PageWriterCapture {
    Box::new(WriterReader { reader, lookup, wire_size, guard: None })
}

struct WriterReader<R> {
    reader: ActivityReader<R>,
    lookup: WriterLookup,
    wire_size: WriterWireSize,
    guard: Option<PageWaitGuard>,
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for WriterReader<R> {
    type Frame = WriterRead;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<WriterRead> {
        let captured = self.reader.read_page_wait_writers(&self.lookup, self.wire_size).await?;
        self.guard = Some(captured.guard);
        Ok(captured.read)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.reader.verify_page_wait_context(self.guard.as_ref().ok_or_else(invalid_data)?).await
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.reader.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}
