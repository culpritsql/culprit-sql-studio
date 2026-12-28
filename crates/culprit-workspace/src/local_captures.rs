//! An optional local-original reader is independent of native providers and warehouse adapters.
#[cfg(feature = "collector")]
use culprit_core::LocalCaptureReadPlan;
pub use culprit_core::{LocalCaptureAnalysisKind, LocalSnapshotReport};
use culprit_model::{error::Result, limits::OperationHandle};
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
mod own_settings;
pub use own_settings::LocalOwnSettings;
#[cfg(feature = "collector")]
pub(crate) use own_settings::SettingsRead;
mod own_query_history;
pub use own_query_history::LocalOwnQueryHistory;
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
    Snapshot(LocalSnapshotAnalysis),
    Catalog(Box<LocalCatalogAnalysis>),
    Blocking(Box<LocalBlockingAnalysis>),
    SessionCensus(Box<LocalSessionCensus>),
    Replication(Box<LocalReplication>),
    WaitCounters(Box<LocalWaitCounters>),
    /// A history that a server keeps itself, in the rows of its own engine.
    History(Box<LocalOwnHistory>),
    /// A settings capture explained by the engine that declares its saved report.
    Settings(Box<LocalOwnSettings>),
    /// A query-history capture explained by the engine that declares its saved report.
    QueryHistory(Box<LocalOwnQueryHistory>),
}
impl LocalCapturedAnalysis {
    pub fn kind(&self) -> LocalCaptureAnalysisKind {
        match self {
            Self::IncidentHistory(_) => LocalCaptureAnalysisKind::IncidentHistory,
            Self::SourceOverhead(_) => LocalCaptureAnalysisKind::SourceOverhead,
            Self::Snapshot(analysis) => analysis.report().kind(),
            Self::Catalog(analysis) => analysis.kind,
            Self::Blocking(_) => LocalCaptureAnalysisKind::Blocking,
            Self::SessionCensus(_) => LocalCaptureAnalysisKind::SessionCensus,
            Self::Replication(_) => LocalCaptureAnalysisKind::Replication,
            Self::WaitCounters(_) => LocalCaptureAnalysisKind::WaitCounters,
            Self::History(history) => LocalCaptureAnalysisKind::Engine(history.report().kind()),
            Self::Settings(settings) => LocalCaptureAnalysisKind::Engine(settings.report().kind()),
            Self::QueryHistory(history) => LocalCaptureAnalysisKind::Engine(history.report().kind()),
        }
    }

    /// The owner recorded by the original capture. A missing identity fails closed; source acquisition metadata
    /// whose engine was never established is admitted only through [`Self::admit_in`].
    pub fn captured_engine(&self) -> Result<culprit_model::EngineId> {
        match self {
            Self::SourceOverhead(source) => source.captured_engine().cloned().ok_or_else(missing_owner),
            Self::Snapshot(snapshot) => Ok(snapshot.original().read().description.target.engine()),
            Self::IncidentHistory(history) => Ok(history.engine.clone()),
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
            Self::WaitCounters(counters) => Ok(counters.engine.clone()),
            Self::History(history) => Ok(history.read().description.target.engine()),
            Self::Settings(settings) => Ok(settings.read().description.target.engine()),
            Self::QueryHistory(history) => history.captured_engine(),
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
        || crate::store::is_connection_not_found(error)
}

pub(crate) fn denied_capture_scope(name: &str) -> culprit_model::error::Error {
    culprit_model::locate_error!(crate::store::connection_not_found(name), "workspace.local_capture.route_denied")
}

mod own_history;
pub use own_history::LocalOwnHistory;
