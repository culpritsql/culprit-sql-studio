//! One bounded native Agent reader serves explicit scan diagnostics and the retained Snapshot owner.
mod decode;
mod layout;
mod native;
pub(crate) use native::{ReadSubject, capture};
mod sql;
use crate::{
    conn::Pool,
    read::{
        NativeRead, Parameter, ReadError, ReadSession, integer, invalid_data, optional_integer, optional_text,
        stops_remaining_reads, text,
    },
    value::Rec,
};
use culprit_model::{Coverage, Error, ErrorCode, Result, SharedResourceKind};
use culprit_mssql_knowledge::agent_jobs::capture::AgentInventory;
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

const MAX_JOB_ROWS: u32 = 128;
const MAX_STEP_ROWS: u32 = 256;
const MAX_HISTORY_ROWS: u32 = 256;
const MAX_SOURCE_QUERIES: u32 = 13;

pub(crate) fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 64,
        max_snapshot_rows: culprit_mssql_knowledge::agent_jobs::MAX_ROWS,
        max_queries: MAX_SOURCE_QUERIES,
        max_pages: 32,
        page_bytes: 256 * 1024,
        total_bytes: 2 * 1024 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..Default::default()
    })
}
pub fn collection_budget(caller: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(caller, bounded_budget(caller))
}

pub type AgentJobsCapture = Box<dyn NativeFrozenCapture<Frame = AgentInventory, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    requested: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<AgentJobsCapture> {
    if !match subject {
        CollectionSubject::Database => true,
        CollectionSubject::Shared { resource } => resource.kind == SharedResourceKind::Instance,
        CollectionSubject::ConfiguredConnection { .. } => false,
    } {
        return Err(unsupported());
    }
    let budget = collection_budget(requested);
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(Box::new(Reader::new(io, subject.clone(), budget, host, port)))
}
struct Reader<R> {
    io: R,
    subject: CollectionSubject,
    budget: CollectionBudget,
    host: String,
    port: u16,
    verified: bool,
}
impl<R> Reader<R> {
    fn new(io: R, subject: CollectionSubject, budget: CollectionBudget, host: String, port: u16) -> Self {
        Self { io, subject, budget, host, port, verified: false }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for Reader<R> {
    type Frame = AgentInventory;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<AgentInventory> {
        self.verified = false;
        let read =
            capture(&mut self.io, ReadSubject::Selected(&self.subject), &self.budget, &self.host, self.port).await?;
        self.verified = true;
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.verified)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
pub(crate) async fn collect(pool: Arc<Pool>, host: &str, port: u16) -> (Option<AgentInventory>, Coverage) {
    let budget = bounded_budget(&CollectionBudget::default());
    let mut io = ReadSession::new(pool, budget.clone());
    collect_from(&mut io, &budget, host, port).await
}
pub(crate) async fn collect_from<R: NativeRead>(
    io: &mut R,
    budget: &CollectionBudget,
    host: &str,
    port: u16,
) -> (Option<AgentInventory>, Coverage) {
    let result = capture(io, ReadSubject::Connected, budget, host, port).await;
    let shutdown = culprit_protocol::SettledSession::settle_session(&mut crate::read::ReadSettlement(io)).await;
    let mut coverage = Coverage::default();
    let read = match result {
        Ok(read) if shutdown == culprit_protocol::SourceShutdown::Quiescent => match source_coverage(&read) {
            Ok(recorded) => {
                coverage = recorded;
                Some(read)
            }
            Err(error) => {
                for source in SOURCES {
                    coverage.source_failed(source, &error);
                }
                None
            }
        },
        Ok(_) => None,
        Err(error) => {
            for source in SOURCES {
                coverage.source_failed(source, &error);
            }
            None
        }
    };
    if shutdown == culprit_protocol::SourceShutdown::Unconfirmed {
        for source in SOURCES {
            coverage.source_failed(source, &CollectionStop::CancellationUnconfirmed.error());
        }
    }
    (read, coverage)
}
const SOURCES: [&culprit_model::Source; 4] = [
    &crate::sources::AGENT_JOBS,
    &crate::sources::AGENT_STEPS,
    &crate::sources::AGENT_HISTORY,
    &crate::sources::AGENT_CONTEXT,
];
fn source_coverage(read: &AgentInventory) -> Result<Coverage> {
    let mapped = read
        .sources
        .iter()
        .map(|outcome| {
            SOURCES
                .into_iter()
                .find(|source| source.name == outcome.source)
                .map(|source| (source, outcome))
                .ok_or_else(invalid_data)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut coverage = Coverage::default();
    for (source, outcome) in mapped {
        match outcome.state {
            culprit_model::SourceState::Collected
            | culprit_model::SourceState::Empty
            | culprit_model::SourceState::NotApplicable => coverage.recorded(source, outcome.state, None),
            _ => coverage.recorded_message(
                source,
                outcome.state,
                culprit_model::message!("view.mssql_agent_jobs.source.gap"),
            ),
        }
    }
    Ok(coverage)
}

pub(crate) fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("view.mssql_agent_jobs.unavailable"))
}

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod native_tests;
