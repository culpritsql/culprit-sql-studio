//! An optional local-original reader is independent of native providers and warehouse adapters.
#[cfg(feature = "collector")]
use culprit_core::LocalCaptureReadPlan;
pub use culprit_core::{LocalCaptureAnalysisKind, LocalSnapshotReport};
use culprit_core::{
    MemoryClerkReport, Result, RuntimePopulationMembership, limits::OperationHandle,
    page_server_read_report::PageServerReadReport, telemetry::CapturedOperationalRead,
};
use std::{future::Future, pin::Pin, time::Duration};

#[cfg(feature = "collector")]
mod outbox;
#[cfg(feature = "collector")]
pub use outbox::OutboxCaptureReader;
mod operational;
pub use operational::{LocalOperationalCapture, LocalSnapshotAnalysis};
mod blocking;
pub use blocking::{LocalActivityRead, LocalBlockingAnalysis};
mod replication;
pub use replication::LocalReplication;
mod wait_counters;
pub use wait_counters::LocalWaitCounters;
mod pool_settings;
pub use pool_settings::LocalPoolSettings;
mod incident_history;
pub use incident_history::LocalIncidentHistory;
mod source_overhead;
pub use source_overhead::LocalSourceOverhead;
mod session_census;
pub use session_census::LocalSessionCensus;

/// The host delegates one saved connection; the reader independently checks the original journal association.
/// The operation begins before lookup/queueing and is never replaced after work starts.
pub struct LocalCaptureRequest<'a> {
    pub connection: &'a str,
    pub observation_id: &'a str,
    pub analysis: LocalCaptureAnalysisKind,
    pub operation: OperationHandle,
}

pub type LocalCaptureTask<'a> = Pin<Box<dyn Future<Output = Result<LocalCapturedAnalysis>> + Send + 'a>>;

#[derive(Debug)]
pub enum LocalCapturedAnalysis {
    IncidentHistory(Box<LocalIncidentHistory>),
    SourceOverhead(Box<LocalSourceOverhead>),
    ManagedInstanceResources(Box<LocalManagedInstanceResources>),
    PageServerReads(LocalPageServerReads),
    QueryWaitFragments(Box<LocalQueryWaitFragments>),
    RuntimeFragments(Box<LocalRuntimeFragments>),
    MemoryClerks(LocalMemoryClerks),
    HyperscaleLogComponents(LocalHyperscaleLogComponents),
    Snapshot(LocalSnapshotAnalysis),
    Blocking(Box<LocalBlockingAnalysis>),
    SessionCensus(Box<LocalSessionCensus>),
    Replication(Box<LocalReplication>),
    PoolSettings(Box<LocalPoolSettings>),
    WaitCounters(Box<LocalWaitCounters>),
}
impl LocalCapturedAnalysis {
    pub fn kind(&self) -> LocalCaptureAnalysisKind {
        match self {
            Self::IncidentHistory(_) => LocalCaptureAnalysisKind::IncidentHistory,
            Self::SourceOverhead(_) => LocalCaptureAnalysisKind::SourceOverhead,
            Self::PageServerReads(_) => LocalCaptureAnalysisKind::PageServerReads,
            Self::QueryWaitFragments(_) => LocalCaptureAnalysisKind::QueryWaitFragments,
            Self::RuntimeFragments(_) => LocalCaptureAnalysisKind::RuntimeFragments,
            Self::MemoryClerks(_) => LocalCaptureAnalysisKind::MemoryClerks,
            Self::HyperscaleLogComponents(_) => LocalCaptureAnalysisKind::HyperscaleLogComponents,
            Self::Snapshot(analysis) => analysis.report().kind(),
            Self::Blocking(_) => LocalCaptureAnalysisKind::Blocking,
            Self::SessionCensus(_) => LocalCaptureAnalysisKind::SessionCensus,
            Self::Replication(_) => LocalCaptureAnalysisKind::Replication,
            Self::PoolSettings(_) => LocalCaptureAnalysisKind::PoolSettings,
            Self::WaitCounters(_) => LocalCaptureAnalysisKind::WaitCounters,
            Self::ManagedInstanceResources(_) => LocalCaptureAnalysisKind::ManagedInstanceResources,
        }
    }
}

/// The default host has no local-capture capability. Installing this interface grants no native source rights.
pub trait LocalCaptureReader: Send + Sync {
    fn timeout(&self) -> Duration;
    fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a>;
}

/// Fresh reanalysis of canonical local originals, never deserialized from a report cache or a warehouse wrapper.
/// Private construction keeps the raw read/projection boundary inside the original-capture owner.
#[derive(Debug)]
pub struct LocalPageServerReads {
    report: Box<PageServerReadReport>,
    history_from: String,
    history_until: String,
    population_membership: Option<RuntimePopulationMembership>,
    collected_from: String,
    collected_until: String,
    bytes_read: u64,
}
impl LocalPageServerReads {
    pub fn report(&self) -> &PageServerReadReport {
        &self.report
    }
    /// The original native history window, not elapsed collection or verification work.
    pub fn history_from(&self) -> &str {
        &self.history_from
    }
    pub fn history_until(&self) -> &str {
        &self.history_until
    }
    /// Original source semantics only; absent metadata establishes no complete native catalog.
    pub fn population_membership(&self) -> Option<&RuntimePopulationMembership> {
        self.population_membership.as_ref()
    }
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    /// Local manifest/artifact bytes actually verified. This is neither native I/O nor source CPU work.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}

/// Original Operational rows and their fresh interpretation share one authenticated local read.
/// Shared-instance data stays independent of a selected database or its current native member.
#[derive(Debug)]
pub struct LocalMemoryClerks {
    original: LocalOperationalCapture,
    report: Box<MemoryClerkReport>,
}
impl LocalMemoryClerks {
    pub fn original(&self) -> &LocalOperationalCapture {
        &self.original
    }
    pub fn into_read(self) -> Box<CapturedOperationalRead> {
        self.original.into_read()
    }
    pub fn report(&self) -> &MemoryClerkReport {
        &self.report
    }
}

/// One original bounded component capture; no current route or native source is acquired by this value.
#[derive(Debug)]
pub struct LocalHyperscaleLogComponents {
    original: LocalOperationalCapture,
    report: Box<culprit_core::HyperscaleLogComponentReport>,
}
impl LocalHyperscaleLogComponents {
    pub fn original(&self) -> &LocalOperationalCapture {
        &self.original
    }
    pub fn into_read(self) -> Box<CapturedOperationalRead> {
        self.original.into_read()
    }
    pub fn report(&self) -> &culprit_core::HyperscaleLogComponentReport {
        &self.report
    }
}

mod managed_instance_resources;
pub use managed_instance_resources::LocalManagedInstanceResources;

/// Exact original wait history, independent of later live database/member/interval metadata.
#[derive(Debug)]
pub struct LocalQueryWaitFragments {
    connection: String,
    read: Box<culprit_core::telemetry::CapturedQueryHistoryRead>,
    report: Box<culprit_core::query_wait_report::QueryWaitFragmentReport>,
    bytes_read: u64,
}
impl LocalQueryWaitFragments {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn read(&self) -> &culprit_core::telemetry::CapturedQueryHistoryRead {
        &self.read
    }
    pub fn report(&self) -> &culprit_core::query_wait_report::QueryWaitFragmentReport {
        &self.report
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub(crate) fn into_read(self) -> Box<culprit_core::telemetry::CapturedQueryHistoryRead> {
        self.read
    }
}

#[derive(Debug)]
pub struct LocalRuntimeFragments {
    connection: String,
    read: Box<culprit_core::telemetry::CapturedQueryHistoryRead>,
    report: Box<culprit_core::query_runtime_report::QueryRuntimeFragmentReport>,
    bytes_read: u64,
}
impl LocalRuntimeFragments {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn read(&self) -> &culprit_core::telemetry::CapturedQueryHistoryRead {
        &self.read
    }
    pub fn report(&self) -> &culprit_core::query_runtime_report::QueryRuntimeFragmentReport {
        &self.report
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub(crate) fn into_read(self) -> Box<culprit_core::telemetry::CapturedQueryHistoryRead> {
        self.read
    }
}

#[cfg(any(feature = "collector", all(test, feature = "evidence")))]
pub(crate) use culprit_synthesis::operational_reports::explain as explain_operational_report;
