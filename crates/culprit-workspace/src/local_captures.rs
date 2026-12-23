//! An optional local-original reader is independent of native providers and warehouse adapters.
use crate::reports::mssql::MemoryClerkReport;
#[cfg(feature = "collector")]
use culprit_core::LocalCaptureReadPlan;
pub use culprit_core::{LocalCaptureAnalysisKind, LocalSnapshotReport};
use culprit_core::{page_server_read_report::PageServerReadReport, telemetry::CapturedOperationalRead};
use culprit_model::{error::Result, limits::OperationHandle, workload::RuntimePopulationMembership};
use std::{future::Future, pin::Pin, time::Duration};

#[cfg(feature = "collector")]
mod outbox;
#[cfg(feature = "collector")]
pub use outbox::{OutboxCaptureReader, OutboxLocalCaptureReader};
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

/// The saved row supplying the grant for a scoped local capture request.
pub struct LocalCaptureRoute<'a> {
    pub id: &'a str,
    pub generation: &'a str,
}

/// The host delegates one saved connection; the reader independently checks the original journal association.
/// The operation begins before lookup/queueing and is never replaced after work starts.
pub struct LocalCaptureRequest<'a> {
    pub connection: &'a str,
    pub route: Option<LocalCaptureRoute<'a>>,
    pub observation_id: &'a str,
    pub analysis: LocalCaptureAnalysisKind,
    pub operation: OperationHandle,
}

/// Trusted local access through the immutable saved id, even after an edit changes its route revision.
#[cfg(feature = "collector")]
pub struct LocalCaptureByIdRequest<'a> {
    pub connection: &'a str,
    pub connection_id: &'a str,
    /// Scans use the issuing generation. `None` permits historical inspection by saved id only.
    pub generation: Option<&'a str>,
    pub observation_id: &'a str,
    pub analysis: LocalCaptureAnalysisKind,
    pub operation: OperationHandle,
}

pub type LocalCaptureTask<'a> = Pin<Box<dyn Future<Output = Result<LocalCapturedAnalysis>> + Send + 'a>>;
pub type LocalCaptureIdsTask<'a> = Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + 'a>>;

#[derive(Debug)]
pub enum LocalCapturedAnalysis {
    IncidentHistory(Box<LocalIncidentHistory>),
    SourceOverhead(Box<LocalSourceOverhead>),
    QueryWaitFragments(Box<LocalQueryWaitFragments>),
    RuntimeFragments(Box<LocalRuntimeFragments>),
    Snapshot(LocalSnapshotAnalysis),
    Catalog(Box<LocalCatalogAnalysis>),
    Blocking(Box<LocalBlockingAnalysis>),
    SessionCensus(Box<LocalSessionCensus>),
    Replication(Box<LocalReplication>),
    Mssql(MssqlCapturedAnalysis),
}
impl LocalCapturedAnalysis {
    pub fn kind(&self) -> LocalCaptureAnalysisKind {
        match self {
            Self::IncidentHistory(_) => LocalCaptureAnalysisKind::IncidentHistory,
            Self::SourceOverhead(_) => LocalCaptureAnalysisKind::SourceOverhead,
            Self::QueryWaitFragments(_) => LocalCaptureAnalysisKind::QueryWaitFragments,
            Self::RuntimeFragments(_) => LocalCaptureAnalysisKind::RuntimeFragments,
            Self::Mssql(analysis) => LocalCaptureAnalysisKind::Mssql(analysis.kind()),
            Self::Snapshot(analysis) => analysis.report().kind(),
            Self::Catalog(analysis) => analysis.kind,
            Self::Blocking(_) => LocalCaptureAnalysisKind::Blocking,
            Self::SessionCensus(_) => LocalCaptureAnalysisKind::SessionCensus,
            Self::Replication(_) => LocalCaptureAnalysisKind::Replication,
        }
    }

    /// The owner recorded by the original capture. A missing identity fails closed; source acquisition metadata
    /// whose engine was never established is admitted only through [`Self::admit_in`].
    pub fn captured_engine(&self) -> Result<culprit_model::EngineId> {
        match self {
            Self::SourceOverhead(source) => source.captured_engine().cloned().ok_or_else(missing_owner),
            Self::Snapshot(snapshot) => Ok(snapshot.original().read().description.target.engine()),
            Self::Mssql(analysis) => analysis.captured_engine(),
            Self::IncidentHistory(history) => Ok(history.engine.clone()),
            Self::QueryWaitFragments(fragments) => Ok(fragments.read.description.target.engine()),
            Self::RuntimeFragments(fragments) => Ok(fragments.read.description.target.engine()),
            Self::Catalog(catalog) => Ok(catalog.section.header.provenance.engine.clone()),
            Self::Blocking(blocking) => {
                let original = blocking.original.source.target.engine();
                if blocking.followup.source.target.engine() != original {
                    return Err(missing_owner());
                }
                Ok(original)
            }
            Self::SessionCensus(census) => Ok(census.original.source.target.engine()),
            Self::Replication(replication) => Ok(replication.source.target.engine()),
        }
    }

    /// Admit a fresh local analysis: its owner must be admitted by `roster` and, when a route is known, equal the
    /// route's engine. Source acquisition metadata follows the one shared engine invariant.
    pub fn admit_in(
        &self,
        roster: &culprit_model::Roster,
        route_engine: Option<&culprit_model::EngineId>,
    ) -> Result<()> {
        match self {
            Self::SourceOverhead(source) => source.admit_in(roster, route_engine),
            other => require_owner(&other.captured_engine()?, roster, route_engine),
        }
    }
}

pub(crate) fn require_owner(
    engine: &culprit_model::EngineId,
    roster: &culprit_model::Roster,
    route_engine: Option<&culprit_model::EngineId>,
) -> Result<()> {
    roster.require(engine)?;
    if route_engine.is_some_and(|route| route != engine) {
        return Err(culprit_model::error_detail::DeliveryProblem::InvalidContract.error());
    }
    Ok(())
}

fn missing_owner() -> culprit_model::error::Error {
    culprit_model::error_detail::DeliveryProblem::InvalidContract.error()
}

/// Presentation of one verified catalog capture, retaining its independent client and native clocks.
#[derive(Debug)]
pub struct LocalCatalogAnalysis {
    kind: LocalCaptureAnalysisKind,
    original: culprit_protocol::DiagnosticCaptureRef,
    collected_from: String,
    collected_until: String,
    bytes_read: u64,
    section: culprit_model::GenericSection,
}

impl LocalCatalogAnalysis {
    pub fn original(&self) -> &culprit_protocol::DiagnosticCaptureRef {
        &self.original
    }
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub fn section(&self) -> &culprit_model::GenericSection {
        &self.section
    }
}

/// Trusted local readers are given a saved id and cannot be installed as agent readers.
#[cfg(feature = "collector")]
pub trait LocalCaptureIdReader: Send + Sync {
    fn timeout(&self) -> Duration;
    fn analyze<'a>(&'a self, request: LocalCaptureByIdRequest<'a>) -> LocalCaptureIdTask<'a>;
}

#[cfg(feature = "collector")]
pub type LocalCaptureIdTask<'a> = Pin<Box<dyn Future<Output = Result<LocalCaptureById>> + Send + 'a>>;

/// A local analysis and the saved identity checked by the outbox when it opened the original.
#[cfg(feature = "collector")]
#[derive(Debug)]
pub struct LocalCaptureById {
    binding: culprit_native_collector::collector::outbox::CaptureBinding,
    analysis: LocalCapturedAnalysis,
}

#[cfg(feature = "collector")]
impl LocalCaptureById {
    pub fn saved_id(&self) -> &str {
        &self.binding.id
    }

    /// The authenticated lookup must have been scoped to this exact saved generation.
    pub(crate) fn into_scan_analysis(
        self,
        roster: &culprit_model::Roster,
        route: &crate::connection::SavedRoute,
        expected: LocalCaptureAnalysisKind,
    ) -> Result<LocalCapturedAnalysis> {
        if self.binding != route.capture_route().into() || self.analysis.kind() != expected {
            return Err(culprit_model::error_detail::DeliveryProblem::InvalidContract.error());
        }
        self.analysis.admit_in(roster, Some(&route.stored.engine))?;
        if let LocalCapturedAnalysis::SourceOverhead(source) = &self.analysis {
            source.require_attachment(&self.binding)?;
        }
        Ok(self.analysis)
    }

    /// Inspect the local result without separating it from its verified route.
    pub fn analysis(&self) -> &LocalCapturedAnalysis {
        &self.analysis
    }

    pub fn into_analysis(self) -> LocalCapturedAnalysis {
        self.analysis
    }
}

/// The default host has no local-capture capability. Installing this interface grants no native source rights.
pub trait LocalCaptureReader: Send + Sync {
    fn timeout(&self) -> Duration;
    fn analyze<'a>(&'a self, request: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a>;

    fn analyze_authorized<'a>(&'a self, request: AuthorizedLocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
        Box::pin(async move {
            (request.authority.check)()?;
            request.authority.roster.require(&request.authority.engine)?;
            let analysis = self.analyze(request.lookup()).await?;
            analysis.admit_in(&request.authority.roster, Some(&request.authority.engine))?;
            Ok(analysis)
        })
    }

    /// List observation IDs owned by one saved route (IDs only; no load, verify, or analysis).
    fn list_scoped_observation_ids<'a>(&'a self, scope: AuthorizedLocalCaptureScope) -> LocalCaptureIdsTask<'a> {
        Box::pin(async move {
            (scope.authority.check)()?;
            if scope.operation.is_cancelled() {
                return Err(culprit_model::error_detail::CollectionStop::Cancelled.error());
            }
            if scope.operation.remaining().is_zero() {
                return Err(culprit_model::error_detail::CollectionStop::TimedOut.error());
            }
            Ok(Vec::new())
        })
    }
}

/// Authorized route scope for listing capture IDs owned by one saved connection.
pub struct AuthorizedLocalCaptureScope {
    pub(crate) authority: CaptureReadAuthority,
    pub(crate) operation: OperationHandle,
}

/// A selection made with one captured grant, including the saved owner of the lookup.
pub struct AuthorizedLocalCaptureRequest<'a> {
    pub(crate) authority: CaptureReadAuthority,
    pub(crate) observation_id: &'a str,
    pub(crate) analysis: LocalCaptureAnalysisKind,
    pub(crate) operation: OperationHandle,
}

impl AuthorizedLocalCaptureRequest<'_> {
    fn lookup(&self) -> LocalCaptureRequest<'_> {
        LocalCaptureRequest {
            connection: &self.authority.alias,
            route: Some(LocalCaptureRoute { id: &self.authority.id, generation: &self.authority.generation }),
            observation_id: self.observation_id,
            analysis: self.analysis,
            operation: self.operation.clone(),
        }
    }
}

pub(crate) struct CaptureReadAuthority {
    pub(crate) alias: String,
    pub(crate) id: String,
    pub(crate) generation: String,
    pub(crate) check: std::sync::Arc<dyn Fn() -> Result<()> + Send + Sync>,
    pub(crate) roster: std::sync::Arc<culprit_model::Roster>,
    pub(crate) engine: culprit_model::EngineId,
}

/// A denied scope is distinct from an error reading an admitted original.
pub fn capture_scope_denied(error: &culprit_model::error::Error) -> bool {
    error.detail
        == Some(culprit_model::error::ErrorDetail::Outbox(culprit_model::error_detail::OutboxProblem::MissingCapture))
        || error.diagnostic().and_then(|diagnostic| diagnostic.locator())
            == Some("workspace.local_capture.route_denied")
}

pub(crate) fn denied_capture_scope(name: &str) -> culprit_model::error::Error {
    culprit_model::locate_error!(crate::store::connection_not_found(name), "workspace.local_capture.route_denied")
}

/// Fresh reanalysis of canonical local originals, never deserialized from a report cache or a warehouse wrapper.
/// Private construction keeps the raw read/projection boundary inside the original-capture owner.
#[derive(Debug)]
pub struct LocalPageServerReads {
    pub(crate) engine: culprit_model::EngineId,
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
    report: Box<crate::reports::mssql::HyperscaleLogComponentReport>,
}
impl LocalHyperscaleLogComponents {
    pub fn original(&self) -> &LocalOperationalCapture {
        &self.original
    }
    pub fn into_read(self) -> Box<CapturedOperationalRead> {
        self.original.into_read()
    }
    pub fn report(&self) -> &crate::reports::mssql::HyperscaleLogComponentReport {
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
}

mod mssql;
pub use mssql::MssqlCapturedAnalysis;
