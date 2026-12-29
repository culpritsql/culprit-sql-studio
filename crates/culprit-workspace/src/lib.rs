use culprit_protocol::provider_observation::ProviderReadKind;
#[cfg(feature = "evidence")]
mod checks_synthesis;
#[cfg(feature = "evidence")]
pub use checks_synthesis::ChecksSynthesizer;
#[cfg(feature = "collector")]
pub mod activity_monitor;
pub mod agent;
mod analysis;

pub mod catalog;
pub mod changes;
pub mod cloud;
#[cfg(feature = "evidence")]
pub mod collected_evidence;
#[cfg(feature = "evidence")]
pub mod collected_resources;
#[cfg(feature = "collector")]
mod collection;
#[cfg(feature = "collector")]
pub use collection::inspect_source_overhead;
mod connection;
mod connection_preview;
pub mod connstr;
pub mod credentials;
pub mod deadlocks;
pub mod discover;
mod event_context;
mod execution;
pub mod export;
pub mod files;
#[cfg(feature = "collector")]
mod fleet;
pub mod history;
#[cfg(feature = "auth-azure")]
mod http;
#[cfg(all(test, feature = "auth-azure"))]
#[path = "../../../tests/support/http.rs"]
mod http_fixture;
pub mod import;
pub mod incident_history;
#[cfg(feature = "collector")]
pub mod inventory_onboarding;
mod json;
mod local_capture_actions;
mod local_captures;
#[cfg(feature = "collector")]
pub use local_capture_actions::LocalCaptureScan;
pub use local_captures::{
    AuthorizedLocalCaptureRequest, AuthorizedLocalCaptureScope, LocalActivityRead, LocalBlockingAnalysis,
    LocalCaptureAnalysisKind, LocalCaptureIdsTask, LocalCaptureReader, LocalCaptureRequest, LocalCaptureRoute,
    LocalCaptureTask, LocalCapturedAnalysis, LocalCatalogAnalysis, LocalOperationalCapture, LocalOwnHistory,
    LocalOwnQueryHistory, LocalOwnSettings, LocalReplication, LocalSessionCensus, LocalSnapshotAnalysis,
    LocalSnapshotReport, LocalSourceOverhead, LocalWaitCounters, capture_scope_denied,
};
#[cfg(feature = "collector")]
pub use local_captures::{
    LocalCaptureById, LocalCaptureByIdRequest, LocalCaptureIdReader, LocalCaptureIdTask, OutboxCaptureReader,
    OutboxLocalCaptureReader,
};
#[cfg(feature = "collector")]
pub use scan::captured::{AttachmentOption, ScanAttachment};
pub mod marks;
pub mod native_logs;
pub use native_logs::{ImportedNativeEvents, NativeLogAnalysis, NativeLogArtifact, NativeLogFormat};
mod authentication_tag;
#[cfg(feature = "notify")]
pub mod notify;
mod operation;
pub mod presentation;
mod private_fs;
mod program;
mod progress_presentation;
mod provider_observation;
mod provider_registration;
mod query_log;
#[cfg(test)]
mod read_adapter_tests;
pub mod reading;
mod redaction_ingress;
pub mod registry;
mod reply_admission;
mod reporting;
pub mod reports;
pub mod saved;
mod scan;
pub mod secrets;
mod share;
#[cfg(feature = "analytical-delivery")]
mod source_host;
#[cfg(feature = "analytical-delivery")]
pub use source_host::CollectorRuntime;
mod source_operation;
#[cfg(feature = "collector")]
mod unsettled;
pub use culprit_protocol::{
    CurrentRecoveryTarget, RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, ScanRecoveryRoute,
    ScanRecoveryStatus,
};
mod ssh;
pub mod store;
#[cfg(test)]
mod trends;
mod types;
pub mod window;

use culprit_model::reports::advice::IndexAdvice;
use std::sync::Arc;

pub use culprit_core::SnapshotOptIn;
use culprit_core::{Check, Report};
use culprit_model::reports::drift::Drift;
use culprit_model::{
    EngineId, ServerInfo,
    error::{Error, Result},
    finding::{CheckInfo, LockedCheck},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::connection::ConnectionSpec;
pub use culprit_provider_roster::{
    Provider, ProviderReads, QuerySession, ScanSource, ServerStatement, SourceProfileAdmission, TelemetryProvider,
    TelemetryRequest,
};
pub use provider_observation::{
    ProviderAcquisitionSummary, ProviderAttempt, ProviderCall, ProviderOperationObservation, ProviderReadContext,
    ProviderReadObservation, ProviderReaderSummary,
};

pub use agent::{AgentAccess, ApprovalOutcome, ApprovalRequest, AuditEntry, AuditOutcome};
pub use connection::{ConnectionEdit, ConnectionRemoval};
pub use culprit_core::analysis::source_overhead;
pub use culprit_protocol::connection::SshConfig;
/// A caller who no longer wants a read asks it to stop, and a provider hears of that.
pub use culprit_read::{Unanswered, stoppable};

pub use discover::{Cloud, DiscoveredDatabase, DiscoveryResult};
pub use import::{ImportCandidate, ImportScan, ImportSelection, ImportSkipReason, ImportSource, SkippedImport};
pub use marks::Mark;
pub use operation::BlockingPool;
mod request_operation;
pub use provider_registration::{ProviderConstructionPolicy, ProviderRegistration};
#[cfg(feature = "collector")]
pub use provider_registration::{RecipeQualificationFactory, RecipeQualificationIssuer};
pub use request_operation::{EffectReceipt, RequestOperation, RequestSettlement};
#[cfg(feature = "collector")]
mod qualification_bindings;
pub use connection::{Connections, PasswordPrompt, ProbeRequest, SelectedConnection};
pub use event_context::Timeline;
pub use execution::validate_dashboard_live;
pub use execution::{Execution, PreparedDashboard, PreparedLive, PreparedPlan, QueryPlanRequest};
pub use reply_admission::{admit_progress_reply, admit_window_reply};
pub use reporting::{
    DigestOptions, LocalSavedReport, ReportOptions, ReportSelection, ReportTarget, Reports, resolve_report,
    resolve_snapshot,
};
pub use reporting::{present_report_for_app, report_for_ui};
pub use reports::ReportSummary;
pub use scan::PopulationReports;
#[cfg(feature = "collector")]
pub use scan::{CompletedCaptureAnalysis, CompletedCaptureScanInput};
use secrets::SecretStore;
pub use share::{
    ComparisonOperand, PlanComparisonSource, PlanComparisonTarget, SelectedComparisonSource, SelectedPlanComparison,
    VerifyOptions,
};
use store::{Paths, Store};
pub use types::{
    ConnectionInfo, ConnectionSaveWarning, ConnectionSettings, EventLog, EventsRequest, NewConnection, ParsedConnection,
};

/// Builds a provider for a connection; lets an embedding app supply its own engine implementation.
pub type ProviderFactory = Arc<dyn Fn(&ConnectionSpec, ProviderReadContext) -> Result<Box<dyn Provider>> + Send + Sync>;

#[cfg(test)]
thread_local! {
    static AFTER_LINT_SELECTION: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    static AFTER_LINT_LOAD: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

struct LintSnapshot {
    generation: String,
    report_id: String,
    snapshot: Arc<culprit_core::SnapshotDraft>,
}

pub(crate) struct RegisteredTokenProvider {
    auth_kind: culprit_model::AuthKind,
    provider: Arc<dyn culprit_auth::DatabaseTokenProvider>,
}

impl RegisteredTokenProvider {
    fn new(provider: Arc<dyn culprit_auth::DatabaseTokenProvider>) -> Result<Self> {
        let auth_kind = provider.auth_kind();
        if !auth_kind.uses_token_provider() {
            return Err(Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")));
        }
        Ok(Self { auth_kind, provider })
    }

    pub(crate) fn auth_kind(&self) -> culprit_model::AuthKind {
        self.auth_kind.clone()
    }

    pub(crate) fn provider(&self) -> &dyn culprit_auth::DatabaseTokenProvider {
        self.provider.as_ref()
    }
}

/// Only an embedding placeholder can be replaced.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecretBinding {
    Placeholder,
    Bound,
}

pub struct Workspace {
    blocking: BlockingPool,
    roster: Arc<culprit_model::Roster>,
    #[cfg(feature = "evidence")]
    warehouse: warehouse_connections::WarehouseConnections,
    paths: Paths,
    store: Store,
    saved: saved::SavedQueries,
    pending_imports: import::PendingImports,
    pending_discoveries: connection_preview::PendingPreview,
    secrets: Arc<dyn SecretStore>,
    secret_binding: SecretBinding,
    authentication: credentials::AuthenticationRegistry,
    cloud: culprit_cloud::CloudServices,
    connection_tokens: std::collections::BTreeMap<String, RegisteredTokenProvider>,
    database_tokens: Option<RegisteredTokenProvider>,
    extra_checks: Vec<Arc<dyn Check>>,
    providers: Vec<(EngineId, ProviderRegistration)>,
    provider_pool: std::sync::Mutex<std::collections::BTreeMap<String, connection::CachedProvider>>,
    lint_cache: std::sync::Mutex<Option<LintSnapshot>>,
    ssh: ssh::Manager,
    run_approvals: execution::approval::Approvals,
    dashboard_bindings: execution::dashboard_binding::DashboardBindings,
    source_gates: source_operation::SourceGates,
    lock_lists: execution::lock_lists::LockLists,
    #[cfg(feature = "collector")]
    seen_logins: source_operation::SeenLogins,
    #[cfg(feature = "collector")]
    qualification_bindings: Arc<qualification_bindings::QualificationBindings>,
}

impl Workspace {
    /// The person's workspace: `CULPRIT_HOME` or the usual config/data directories, secrets in the OS keychain (unless
    /// `CULPRIT_KEYCHAIN=off`).
    pub fn open(roster: Arc<culprit_model::Roster>) -> Result<Workspace> {
        let paths = Paths::resolve()?;
        let keychain = secrets::keychain_enabled();
        let secrets = secrets::store_for(keychain);
        if keychain
            && matches!(paths.config.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            redaction_ingress::RedactionIngress::initialize_new(&paths, secrets.as_ref())?;
        }
        Self::open_existing(paths, secrets, roster)
    }

    fn open_existing(paths: Paths, secrets: Arc<dyn SecretStore>, roster: Arc<culprit_model::Roster>) -> Result<Self> {
        // A restored backup can leave these folders open to others. Only Culprit's own: the reports folder, and the
        // data and config folders when they are the default `…/culprit` ones (never a CULPRIT_HOME someone pointed
        // at a folder of their own).
        let reports_dir = paths.data.join("reports");
        let unreadable = || culprit_model::error::Error::invalid(culprit_model::t!("engine.workspace.unreadable"));
        private_fs::tighten_checked(&reports_dir).map_err(|_| unreadable())?;
        for dir in [&paths.data, &paths.config] {
            if dir.file_name().is_some_and(|n| n == "culprit") {
                private_fs::tighten_checked(dir).map_err(|_| unreadable())?;
            }
        }
        Ok(Workspace::with_paths(paths, secrets, roster))
    }

    /// A workspace whose connections and reports live in `dir`, without reading `CULPRIT_HOME`. Secrets stay in memory
    /// (never the OS keychain) unless `with_secrets` says otherwise.
    pub fn open_in(dir: impl Into<std::path::PathBuf>, roster: Arc<culprit_model::Roster>) -> Workspace {
        let dir = dir.into();
        let paths = Paths { config: dir.clone(), data: dir };
        let mut workspace = Workspace::with_paths(paths, Arc::new(secrets::Memory::default()), roster);
        // Only this constructor supplies an unbound, replaceable placeholder.
        workspace.secret_binding = SecretBinding::Placeholder;
        workspace
    }

    /// Create a new workspace whose secret store can retain its redaction key.
    pub fn create_in(
        dir: impl Into<std::path::PathBuf>,
        roster: Arc<culprit_model::Roster>,
        secrets: Arc<dyn SecretStore>,
    ) -> Result<Workspace> {
        let config = dir.into();
        let paths = Paths { data: config.clone(), config };
        redaction_ingress::RedactionIngress::initialize_new(&paths, secrets.as_ref())?;
        Ok(Workspace::with_paths(paths, secrets, roster))
    }

    fn with_paths(paths: Paths, secrets: Arc<dyn SecretStore>, roster: Arc<culprit_model::Roster>) -> Workspace {
        let store = Store::new(&paths);
        let saved = saved::SavedQueries::new(&paths.config);
        #[cfg(feature = "evidence")]
        let warehouse = warehouse_connections::WarehouseConnections::new(paths.config.clone(), roster.clone());
        Workspace {
            blocking: BlockingPool::default(),
            roster,
            #[cfg(feature = "evidence")]
            warehouse,
            paths,
            store,
            saved,
            pending_imports: Default::default(),
            pending_discoveries: Default::default(),
            secrets,
            secret_binding: SecretBinding::Bound,
            authentication: credentials::authentication(),
            cloud: cloud::services(),
            connection_tokens: Default::default(),
            database_tokens: None,
            extra_checks: Vec::new(),
            providers: Vec::new(),
            provider_pool: Default::default(),
            lint_cache: Default::default(),
            ssh: ssh::Manager::default(),
            run_approvals: Default::default(),
            dashboard_bindings: Default::default(),
            source_gates: Default::default(),
            lock_lists: Default::default(),
            #[cfg(feature = "collector")]
            seen_logins: Default::default(),
            #[cfg(feature = "collector")]
            qualification_bindings: Default::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn open_empty_in(dir: impl Into<std::path::PathBuf>, roster: Arc<culprit_model::Roster>) -> Workspace {
        let mut workspace = Self::open_in(dir, roster);
        workspace.authentication = credentials::AuthenticationRegistry::default();
        workspace
    }

    /// Connection metadata, saved routes, reviewed imports and native probes.
    pub fn connections(&self) -> Connections<'_> {
        connection::Connections {
            paths: &self.paths,
            roster: &self.roster,
            store: &self.store,
            secrets: self.secrets.as_ref(),
            authentication: &self.authentication,
            cloud: &self.cloud,
            connection_tokens: &self.connection_tokens,
            database_tokens: self.database_tokens.as_ref(),
            providers: &self.providers,
            provider_pool: &self.provider_pool,
            ssh: &self.ssh,
            source_gates: &self.source_gates,
            lock_lists: &self.lock_lists,
            #[cfg(feature = "collector")]
            seen_logins: &self.seen_logins,
            pending_imports: &self.pending_imports,
            pending_discoveries: &self.pending_discoveries,
            #[cfg(feature = "collector")]
            qualification_bindings: &self.qualification_bindings,
        }
    }

    /// Shared admission for this workspace's bounded background work, including its front doors.
    pub fn blocking(&self) -> &BlockingPool {
        &self.blocking
    }

    pub fn reports(&self) -> Reports<'_> {
        reporting::Reports {
            blocking: self.blocking().clone(),
            paths: &self.paths,
            store: &self.store,
            roster: &self.roster,
            checks: &self.extra_checks,
        }
    }

    /// Native operations with saved-route, approval and publication checks.
    pub fn execution(&self) -> Execution<'_> {
        Execution {
            connections: self.connections(),
            reports: self.reports(),
            saved: &self.saved,
            run_approvals: &self.run_approvals,
            dashboard_bindings: &self.dashboard_bindings,
        }
    }

    /// Changes, cloud metrics and marks tied to a saved route.
    pub fn timeline(&self) -> Timeline<'_> {
        Timeline { connections: self.connections(), reports: self.reports() }
    }

    /// Named local queries. Execution retains ownership of consent and recording a successful run.
    pub fn queries(&self) -> &saved::SavedQueries {
        &self.saved
    }

    /// Show Microsoft Entra ID device codes (the CLI prints them, the app opens a dialog). Without a handler, connections
    /// that need a sign-in fail with a hint instead of waiting for a person.
    pub fn with_sign_in_handler(self, handler: culprit_auth::SignInHandler) -> Workspace {
        culprit_auth::AuthenticationService::set_sign_in_handler(&self.authentication, Some(handler));
        self
    }

    pub fn with_discovery_provider(mut self, provider: Arc<dyn culprit_cloud::DiscoveryProvider>) -> Workspace {
        self.cloud = self.cloud.with_discovery_provider(provider);
        self
    }
    pub fn with_cloud_metrics_provider(mut self, provider: Arc<dyn culprit_cloud::MetricsProvider>) -> Workspace {
        self.cloud = self.cloud.with_metrics_provider(provider);
        self
    }
    pub fn with_posture_provider(mut self, provider: Arc<dyn culprit_cloud::PostureProvider>) -> Workspace {
        self.cloud = self.cloud.with_posture_provider(provider);
        self
    }
    /// Register an authentication mode using the same lifecycle contract as built-in providers.
    /// Refuses `PASSWORD`, `NONE`, and any kind already registered.
    pub fn with_authentication_provider(
        mut self,
        provider: Arc<dyn culprit_auth::DatabaseAuthentication>,
    ) -> Result<Workspace> {
        self.authentication.register(provider)?;
        Ok(self)
    }
    /// Bind an unattended credential owner to one connection. Other connections retain their own identities.
    /// Set-once per connection: a second call for the same connection is refused. Freezes `provider.auth_kind()`
    /// at registration and refuses non-token kinds (`PASSWORD`, `NONE`).
    pub fn with_connection_tokens(
        mut self,
        connection: &str,
        provider: Arc<dyn culprit_auth::DatabaseTokenProvider>,
    ) -> Result<Workspace> {
        self.bind_connection_tokens(connection, provider)?;
        Ok(self)
    }
    fn bind_connection_tokens(
        &mut self,
        connection: &str,
        provider: Arc<dyn culprit_auth::DatabaseTokenProvider>,
    ) -> Result<()> {
        if self.connection_tokens.contains_key(connection) {
            return Err(Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")));
        }
        let registered = RegisteredTokenProvider::new(provider)?;
        self.connection_tokens.insert(connection.into(), registered);
        Ok(())
    }
    #[cfg(feature = "collector")]
    fn tokens_for(&self, connection: &str) -> Option<&RegisteredTokenProvider> {
        self.connection_tokens.get(connection).or(self.database_tokens.as_ref())
    }

    /// Keep passwords and sign-in tokens somewhere else (a vault, a test double).
    /// Only the placeholder from [`Self::open_in`] may be replaced, once.
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretStore>) -> Result<Workspace> {
        if self.secret_binding != SecretBinding::Placeholder {
            return Err(Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")));
        }
        self.secrets = secrets;
        self.secret_binding = SecretBinding::Bound;
        #[cfg(feature = "evidence")]
        self.warehouse.clear_handles();
        Ok(self)
    }
    /// Unattended database token authentication uses this explicit provider without interactive fallback.
    /// Set-once: a second call is refused. Freezes `credential.auth_kind()` at registration and refuses
    /// non-token kinds (`PASSWORD`, `NONE`).
    pub fn with_database_tokens(
        mut self,
        credential: Arc<dyn culprit_auth::DatabaseTokenProvider>,
    ) -> Result<Workspace> {
        if self.database_tokens.is_some() {
            return Err(Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")));
        }
        let registered = RegisteredTokenProvider::new(credential)?;
        self.database_tokens = Some(registered);
        Ok(self)
    }

    pub fn roster(&self) -> &culprit_model::Roster {
        &self.roster
    }

    /// Share the same roster with another runtime composed by this host.
    pub fn shared_roster(&self) -> Arc<culprit_model::Roster> {
        self.roster.clone()
    }

    /// Resolve engine metadata before selecting a driver. A registration failure retains its original error.
    pub fn resolve_driver(
        &self,
        id: &culprit_model::EngineId,
    ) -> std::result::Result<(culprit_model::Engine, ProviderRegistration), registry::DriverAdmissionError> {
        let engine = self.roster.resolve(id).map_err(registry::DriverAdmissionError::Refused)?;
        let registration = self.connections().selected_driver_registration(&engine.id())?;
        Ok((engine, registration))
    }

    /// Select a provider's native factory and static recipe catalog together. Registration is add-only and never
    /// inherits built-in declarations.
    pub fn with_provider(mut self, engine: EngineId, registration: ProviderRegistration) -> Result<Workspace> {
        let admitted = self.roster.require(&engine)?;
        if registration.engine() != &admitted.id() {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        if self.providers.iter().any(|(selected, _)| *selected == engine) {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!("engine.registry.duplicate_provider")));
        }
        self.providers.push((engine, registration));
        Ok(self)
    }

    /// Plug in a check from outside Culprit. It runs, ranks and locks exactly like a built-in check.
    pub fn with_check(mut self, check: Arc<dyn Check>) -> Workspace {
        self.extra_checks.push(check);
        self
    }

    pub fn checks(&self) -> Vec<CheckInfo> {
        culprit_core::analysis::infos_in(&self.extra_checks, &self.roster)
    }

    pub fn locked_checks(&self, server: &ServerInfo) -> Vec<LockedCheck> {
        culprit_core::analysis::locked_in(server, &self.extra_checks, &self.roster)
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Lint migration or DDL SQL offline against `name`'s latest saved snapshot, caching that snapshot per `Workspace`.
    /// Lint SQL against the connection's latest report, with the engine that owns it. `None` before the first scan.
    pub fn lint_sql(
        &self,
        connection: &connection::SelectedConnection<'_>,
        sql: &str,
    ) -> Result<Option<(culprit_model::Engine, Vec<culprit_core::Finding>)>> {
        let connections = self.connections();
        let route = connection.route()?;
        let directory = self.paths.reports_dir(&route.stored.id);
        connections.require_current_route(&route)?;
        let Some(summary) = self::reports::latest_summary(&directory, None)? else {
            connections.require_current_route(&route)?;
            return Ok(None);
        };
        #[cfg(test)]
        if let Some(after_selection) = AFTER_LINT_SELECTION.take() {
            after_selection();
        }
        connections.require_current_route(&route)?;
        let cached = self.lint_cache.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .filter(|entry| entry.generation == route.stored.generation && entry.report_id == summary.id)
                .map(|entry| Arc::clone(&entry.snapshot))
        });
        let snapshot = match cached {
            Some(snapshot) => snapshot,
            None => {
                let mut snapshot = self::reports::decode_snapshot_in(
                    &self::reports::report_path(&directory, &summary.id)?,
                    Some(self.roster()),
                )?;
                #[cfg(test)]
                if let Some(after_load) = AFTER_LINT_LOAD.take() {
                    after_load();
                }
                connections.require_current_route(&route)?;
                let engine = self.roster.require(&route.stored.engine)?;
                culprit_core::ResolvedSnapshot::open(&snapshot, self.roster(), engine)?;
                snapshot.render_recorded_messages();
                let snapshot = Arc::new(snapshot);
                let routes = connections.durable_routes();
                let _route = routes.lock_current(&route)?;
                if let Ok(mut guard) = self.lint_cache.lock() {
                    *guard = Some(LintSnapshot {
                        generation: route.stored.generation.clone(),
                        report_id: summary.id,
                        snapshot: Arc::clone(&snapshot),
                    });
                }
                snapshot
            }
        };
        connections.require_current_route(&route)?;
        let engine = self.roster.require(&route.stored.engine)?;
        let admitted = culprit_core::ResolvedSnapshot::open(&snapshot, self.roster(), engine)?;
        let findings = lint_sql_in(&admitted, sql)?;
        connections.require_current_route(&route)?;
        Ok(Some((engine, findings)))
    }

    pub fn begin_provider_read(&self, kind: ProviderReadKind) -> Result<ProviderReadObservation> {
        ProviderReadObservation::begin(culprit_admission::observation_identity()?.observation_id, kind)
    }
    /// Read the requested workload population. The caller supplies the observation for its own operation.
    pub async fn scan<'a>(
        &self,
        name: &str,
        request: impl Into<ScanRequest<'a>>,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<Box<Report>>> {
        observation.require_kind(ProviderReadKind::Scan)?;
        let connections = self.connections();
        let connection = Box::new(connections.select(name)?);
        self.scan_for(&connection, request, observation).await
    }

    pub async fn scan_for<'a>(
        &self,
        connection: &connection::SelectedConnection<'_>,
        request: impl Into<ScanRequest<'a>>,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<Box<Report>>> {
        let ScanRequest { options, query_log } = request.into();
        Box::pin(self.scan_observation_for(connection, options, query_log, None, observation))
            .await
            .map(provider_reads::requested_call)
    }

    pub async fn scan_populations(
        &self,
        name: &str,
        options: &SnapshotOptions,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<PopulationReports>> {
        observation.require_kind(ProviderReadKind::Scan)?;
        let connections = self.connections();
        let connection = Box::new(connections.select(name)?);
        self.scan_populations_for(&connection, options, observation).await
    }

    pub async fn scan_populations_for(
        &self,
        connection: &connection::SelectedConnection<'_>,
        options: &SnapshotOptions,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<PopulationReports>> {
        Box::pin(self.scan_observation_for(connection, options, None, None, observation)).await
    }

    async fn scan_observation_for(
        &self,
        connection: &connection::SelectedConnection<'_>,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        captured: Option<scan::CapturedScanEvidence>,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<PopulationReports>> {
        observation.require_kind(ProviderReadKind::Scan)?;
        let route = Box::new(connection.route()?);
        Box::pin(self.scan_observation_on(&route, options, query_log, captured, observation)).await
    }

    #[cfg(all(test, feature = "collector"))]
    pub(crate) async fn scan_on(
        &self,
        route: &connection::SavedRoute,
        options: &SnapshotOptions,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<Box<Report>>> {
        let call = Box::pin(self.scan_observation_on(route, options, None, None, observation)).await?;
        Ok(provider_reads::requested_call(call))
    }

    pub(crate) async fn scan_observation_on(
        &self,
        route: &connection::SavedRoute,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        captured: Option<scan::CapturedScanEvidence>,
        observation: ProviderOperationObservation,
    ) -> Result<ProviderCall<PopulationReports>> {
        Box::pin(self.scan_observation_and_route(route, options, query_log, captured, observation)).await?.0
    }

    pub(crate) async fn scan_observation_and_route(
        &self,
        route: &connection::SavedRoute,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        captured: Option<scan::CapturedScanEvidence>,
        observation: ProviderOperationObservation,
    ) -> Result<(Result<ProviderCall<PopulationReports>>, connection::SavedRoute)> {
        observation.require_kind(ProviderReadKind::Scan)?;
        let connections = self.connections();
        connections.require_current_route(route)?;
        let name = route.name.as_str();
        let stored = &route.stored;
        let engine = self.roster.require(&stored.engine)?;
        let report_dir = self.paths.reports_dir(&stored.id);
        let saved = stored.query_log.as_deref().map(std::path::Path::new);
        // Auto-linking writes a new generation. A scan with a journal-bound capture must stay on the
        // selected generation, using only an explicit or already-linked log.
        let linked = if captured.is_none() && query_log.is_none() && saved.is_none() {
            connections.discover_query_log_on(route, engine)?
        } else {
            None
        };
        let found = linked.as_ref().map(|(path, _)| path.as_path());
        let route = linked.as_ref().map_or(route, |(_, successor)| successor);
        let query_log = query_log.or(saved).or(found);
        // Once the log is linked, setup and settlement errors belong to the same successor.
        let outcome = async {
            let scan = scan::Scan::begin(self.blocking(), report_dir, &self.extra_checks, &self.roster, engine);
            let mut operation = connections.source_operation_on(route, observation).await?;
            let opened = connections.normal_provider_on(route, engine, operation.observation()).await;
            let provider = match opened {
                Ok(provider) => provider,
                Err(error) => {
                    let settled = operation.finish_call(Err(error), culprit_protocol::SourceShutdown::Quiescent).await;
                    connections.require_current_route(route)?;
                    return Ok(settled);
                }
            };
            if let Err(error) = connections.require_current_route(route) {
                let settled = operation.finish_call(Err(error), provider.source_shutdown()).await;
                return Ok(settled);
            }
            operation.native_started();
            let result = async {
                let acquisition = operation::while_wanted(provider.acquire_populations(name, options)).await;
                let acquisition = connections.forget_rejected(route, acquisition)?;
                ensure_source_quiet(provider.as_ref())?;
                let log = query_log.map(|path| scan::QueryLog { path, discovered: found.is_some() });
                let authorize = || connections.require_current_route(route);
                authorize()?;
                let inputs = scan.collect_inputs(provider.as_ref(), acquisition, name, options, log, &authorize);
                operation::while_wanted(inputs).await
            }
            .await;
            let call = operation.finish_call(result, provider.source_shutdown()).await;
            drop(provider);
            connections.require_current_route(route)?;
            let (result, finalization, acquisition) = call.into_parts();
            let result = result.ok_or_else(|| culprit_model::error_detail::DeliveryProblem::Integrity.error())?;
            let mut collected = match result {
                Ok(collected) => collected,
                Err(error) => {
                    return Ok(ProviderCall::completed(Err(error), finalization, acquisition));
                }
            };
            if let Err(error) = &finalization {
                return Ok(ProviderCall::unmaterialized_after_finalization(error.clone(), acquisition));
            }
            if let Some(summary) = &acquisition {
                collected.attach_provider_acquisition(summary.clone())?;
            }
            #[cfg(feature = "collector")]
            if let Some(captured) = captured {
                collected.attach_captured(captured)?;
            }
            connections.require_current_route(route)?;
            // Posture consumes the captured host and database, without a second selection by alias.
            let connection = cloud::metadata(engine, name, &stored.host, stored.database.as_deref());
            if self.cloud.recognizes_posture(&connection) {
                let posture =
                    crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, self.cloud.posture(&connection))
                        .await;
                if let Err(error) = collected.attach_cloud_posture(posture) {
                    connections.require_current_route(route)?;
                    return Ok(ProviderCall::completed(Err(error), finalization, acquisition));
                }
            }
            connections.require_current_route(route)?;
            let completed = collected.finish(connections.durable_routes(), route.clone()).await;
            connections.require_current_route(route)?;
            Ok(ProviderCall::completed(completed, finalization, acquisition))
        }
        .await;
        Ok((outcome, route.clone()))
    }
}

/// Compare two reports with each side interpreted under its admitted owner.
pub fn drift_reports_in(a: &Report, b: &Report, roster: &culprit_model::Roster) -> Result<Drift> {
    let a_scope = resolve_report(a, roster)?;
    let b_scope = resolve_report(b, roster)?;
    reporting::drift_reports_in(&a_scope, &b_scope)
}

/// The dashboard of an admitted report, without a live read.
pub fn dashboard_report_in(report: &culprit_core::ResolvedReport<'_>) -> culprit_model::reports::dashboard::Dashboard {
    culprit_core::analysis::dashboard_in(report)
}

/// Index advice for a report that has already been checked.
pub fn index_advice_in(report: &culprit_core::ResolvedReport<'_>) -> IndexAdvice {
    culprit_core::analysis::index_advice_in(report)
}

/// Lint SQL against a snapshot whose engine was admitted by the caller.
pub fn lint_sql_in(snapshot: &culprit_core::ResolvedSnapshot<'_>, sql: &str) -> Result<Vec<culprit_core::Finding>> {
    let (engine, plans) = reporting::scope(snapshot.engine(), snapshot.roster());
    culprit_core::analysis::lint_sql_in(snapshot.wire(), sql, engine, plans)
}

/// Apply the safe DDL fixes for an admitted snapshot.
pub fn apply_sql_fixes_in(snapshot: &culprit_core::ResolvedSnapshot<'_>, sql: &str) -> Result<(String, usize)> {
    let (engine, plans) = reporting::scope(snapshot.engine(), snapshot.roster());
    culprit_core::analysis::apply_sql_fixes_in(snapshot.wire(), sql, engine, plans)
}

#[cfg(test)]
#[path = "../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;

#[cfg(test)]
#[path = "../../../tests/support/disclosure.rs"]
#[allow(dead_code)]
mod disclosure_probe;

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod fixture_admission;

#[cfg(all(test, feature = "collector"))]
pub(crate) fn capture_fixture_roster() -> std::sync::Arc<culprit_model::Roster> {
    std::sync::Arc::new(culprit_portable_roster::builtin_roster())
}

#[cfg(test)]
mod tests;

fn ensure_source_quiet(provider: &dyn ScanSource) -> culprit_model::error::Result<()> {
    if provider.source_shutdown() == culprit_protocol::SourceShutdown::Unconfirmed {
        return Err(culprit_model::error_detail::CollectionStop::CancellationUnconfirmed.error());
    }
    Ok(())
}

pub use local_captures::LocalIncidentHistory;
mod provider_reads;
pub use provider_reads::{ProbeTask, ProjectedRead, ScanRequest, present_probe_attempt};

#[cfg(feature = "evidence")]
pub mod evidence;
#[cfg(feature = "evidence")]
pub use crate::evidence::{
    BuiltinWarehouseReplies, IncidentTime, WarehouseArtifactsTask, WarehouseFleetReader, WarehouseFleetTask,
    WarehouseIncidentReader, WarehouseIncidentTask, WarehouseResourcesTask, WarehouseWindowTask,
};
pub use culprit_admission::recovery_config;
#[cfg(feature = "evidence")]
mod warehouse_connections;

pub mod plan_io;

/// Writes the types that the app reads from this package. Only the package in `contracts/` calls it.
#[ts_rs::writer]
#[doc(hidden)]
pub fn export_types(config: &ts_rs::Config) -> Result<(), ts_rs::ExportError> {
    agent::export_types(config)?;
    catalog::export_types(config)?;
    connection_preview::export_types(config)?;
    import::export_types(config)?;
    marks::export_types(config)?;
    reports::export_types(config)?;
    saved::export_types(config)?;
    scan::export_types(config)?;
    types::export_types(config)
}
