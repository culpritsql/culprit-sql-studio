//! Rows and authority from streamed SQL Server reads that belong to one database.
#[cfg(feature = "plan-codecs")]
pub mod capture;
use crate::{
    dataset::MssqlDataset, query_store::compilation::MssqlQueryCompilation, read_sources,
    resources::hyperscale_log_components::HyperscaleLogComponent, source_read::MssqlQuestion,
};
use culprit_protocol::{
    CollectionTarget, LocalResourceReadScope, NativeReadContext, QueryIdGeneration, SourcePartition,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogicalRead {
    QueryCompilation,
    HyperscaleLogComponents,
}
impl LogicalRead {
    pub const fn dataset(self) -> MssqlDataset {
        match self {
            Self::QueryCompilation => MssqlDataset::QueryCompilation,
            Self::HyperscaleLogComponents => MssqlDataset::HyperscaleLogComponents,
        }
    }
    pub const fn question(self) -> MssqlQuestion {
        match self {
            Self::QueryCompilation => MssqlQuestion::CompilationHistory,
            Self::HyperscaleLogComponents => MssqlQuestion::HyperscaleLogComponents,
        }
    }
    pub const fn source(self) -> &'static str {
        match self {
            Self::QueryCompilation => read_sources::query_store::QUERY_COMPILATION.id,
            Self::HyperscaleLogComponents => read_sources::resources::HYPERSCALE_LOG_COMPONENTS.id,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::QueryCompilation => "query-compilation-state",
            Self::HyperscaleLogComponents => self.source(),
        }
    }
}
pub struct LogicalFocus {
    pub owner: LocalResourceReadScope,
    /// The query that a failed run names.
    pub query: Option<RecordedQuery>,
}
pub struct RecordedQuery {
    pub id: String,
    pub query_ids: QueryIdGeneration,
}
pub struct LogicalHeader {
    pub read: LogicalRead,
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub observed_from: String,
    pub execution: Option<NativeReadContext>,
}
pub enum LogicalRow {
    Compilation(Box<MssqlQueryCompilation>),
    LogComponent(Box<HyperscaleLogComponent>),
}
