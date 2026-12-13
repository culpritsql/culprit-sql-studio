//! Focused compiler admission retains one native reader through final authority verification.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
use culprit_mssql_knowledge::request_work::compiler::{CompilerLookup, CompilerRead, MAX_FOCUSED_COMPILER_GATEWAYS};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub fn focused_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_FOCUSED_COMPILER_GATEWAYS as u32 + 1,
        max_snapshot_rows: MAX_FOCUSED_COMPILER_GATEWAYS as u32 + 1,
        max_pages: 4,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        max_sql_bytes: 16 * 1024,
        max_queries: 12 + ReadSession::SESSION_SETUP_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    })
}

pub type CompilerCapture = Box<dyn NativeFrozenCapture<Frame = CompilerRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    lookup: CompilerLookup,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<CompilerCapture> {
    let options = ReadOptions { budget: focused_budget(requested), identity: IdentityDetail::Endpoint };
    let reader = if let Some(guard) = profile {
        if options.budget != *requested {
            return Err(invalid_data());
        }
        crate::activity::open_profiled_collection(pool, options, host, port, guard)?
    } else {
        crate::activity::open_collection(pool, options, host, port)?
    };
    Ok(Box::new(CompilerReader { reader, lookup, owner: None }))
}

struct CompilerReader<R> {
    reader: ActivityReader<R>,
    lookup: CompilerLookup,
    owner: Option<crate::local_source::Context>,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for CompilerReader<R> {
    type Frame = CompilerRead;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<CompilerRead> {
        let (owner, read) = self.reader.capture_focused_compiler_admission(&self.lookup).await?;
        self.owner = Some(owner);
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.reader.verify_compiler_admission(self.owner.as_ref().ok_or_else(invalid_data)?).await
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

#[cfg(test)]
mod tests;
