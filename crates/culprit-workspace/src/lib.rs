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
#[cfg(all(test, feature = "evidence"))]
pub(crate) use culprit_core::retained_synthesis::collected_context;
#[cfg(feature = "evidence")]
pub mod collected_evidence;
#[cfg(feature = "evidence")]
pub mod collected_resources;
#[cfg(feature = "collector")]
mod collection;
#[cfg(feature = "collector")]
pub mod collector;
#[cfg(feature = "collector")]
mod native_capture;
#[cfg(feature = "collector")]
pub use collection::inspect_source_overhead;
#[cfg(feature = "analytical-delivery")]
pub mod collector_service;
mod connection;
mod connection_preview;
pub mod connstr;
pub mod credentials;
pub mod deadlocks;
pub mod discover;
mod event_context;
mod execution;
pub use execution::PreparedPlan;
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
pub use local_capture_actions::{LocalCaptureScan, ScanAttachment};
pub use local_captures::{
    AuthorizedLocalCaptureRequest, AuthorizedLocalCaptureScope, LocalActivityRead, LocalBlockingAnalysis,
    LocalCaptureAnalysisKind, LocalCaptureIdsTask, LocalCaptureReader, LocalCaptureRequest, LocalCaptureRoute,
    LocalCaptureTask, LocalCapturedAnalysis, LocalCatalogAnalysis, LocalHyperscaleLogComponents, LocalMemoryClerks,
    LocalOperationalCapture, LocalPageServerReads, LocalPoolSettings, LocalQueryWaitFragments, LocalReplication,
    LocalRuntimeFragments, LocalSessionCensus, LocalSnapshotAnalysis, LocalSnapshotReport, LocalSourceOverhead,
    LocalWaitCounters, MssqlCapturedAnalysis, capture_scope_denied,
};
#[cfg(feature = "collector")]
pub use local_captures::{
    LocalCaptureById, LocalCaptureByIdRequest, LocalCaptureIdReader, LocalCaptureIdTask, OutboxCaptureReader,
    OutboxLocalCaptureReader,
};
pub mod marks;
pub mod native_logs;
#[cfg(feature = "notify")]
pub mod notify;
mod operation;
pub mod presentation;
mod private_fs;
#[cfg(test)]
mod process {
    #[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
    pub(crate) fn test_child(test: &str) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", test, "--nocapture"]);
        // These fixtures emulate external programs and are deliberately killed. They must not leave truncated LLVM
        // profiles in the parent suite's coverage directory; the parent still records the process-management code.
        command.env("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" });
        command
    }

    pub(crate) fn test_process_command(test: &str) -> culprit_process::Command {
        let mut command = culprit_process::command_with_env_sets(
            std::env::current_exe().unwrap(),
            &[culprit_process::BASE_ENV, &["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"]],
        );
        command.args(["--exact", test, "--nocapture"]);
        command.env("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" });
        command
    }
}
mod program;
mod progress_presentation;
mod provider_registration;
mod query_log;
pub mod reading;
#[allow(dead_code, reason = "Stage 4 integration connects the qualified snapshot and collector inputs")]
mod redaction_ingress;
pub mod registry;
mod reply_admission;
mod reporting;
pub mod reports;
pub mod saved;
mod scan;
pub mod secrets;
mod share;
mod source_operation;
pub use culprit_protocol::{
    CurrentRecoveryTarget, RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, ScanRecoveryRoute,
    ScanRecoveryStatus,
};
mod ssh;
pub mod store;
pub mod trends;
mod types;
pub mod window;

use std::sync::Arc;

use culprit_core::{
    Check, CheckInfo, ConnectionSpec, DeadlockReport, Drift, EngineId, Environment, Error, ExplainMode, LiveState,
    LockedCheck, Plan, Provider, Report, Result, ResultSet, ServerInfo, SessionActionOutcome, SessionActionRequest,
    SnapshotOptions,
};

pub use agent::{AgentAccess, ApprovalOutcome, ApprovalRequest, AuditEntry, AuditOutcome};
/// The extensions a SQLite database file usually has (the app's file picker filters on them).
pub use connection::ConnectionRemoval;
pub use culprit_core::SshConfig;
pub use culprit_core::analysis::{query_runtime_fragments, query_wait_fragments, source_overhead};

pub use discover::{Cloud, DiscoveredDatabase, DiscoveryResult};
pub use import::{
    ImportCandidate, ImportRequest, ImportScan, ImportSelection, ImportSkipReason, ImportSource, SkippedImport,
};
pub use marks::Mark;
pub use operation::run_blocking;
mod request_operation;
#[cfg(feature = "collector")]
pub use provider_registration::{ProfileSourceFactory, RecipeQualificationFactory, RecipeQualificationIssuer};
pub use provider_registration::{ProviderConstructionPolicy, ProviderRegistration};
pub use request_operation::{EffectReceipt, RequestOperation, RequestSettlement};
#[cfg(feature = "collector")]
mod qualification_bindings;
pub use connection::Connections;
pub use execution::Execution;
pub use reply_admission::{admit_progress_reply, admit_window_reply};
pub use reporting::{LocalSavedReport, ReportSelection, Reports, resolve_report, resolve_snapshot};
pub use reports::ReportSummary;
pub use scan::PopulationReports;
#[cfg(feature = "collector")]
pub use scan::{CompletedCaptureAnalysis, CompletedCaptureScanInput};
use secrets::SecretStore;
pub use share::{ComparisonOperand, PlanComparisonSource, SelectedPlanComparison};
use store::{Paths, Store};
pub use types::{
    ConnectionInfo, ConnectionSaveWarning, ConnectionSettings, EventLog, EventsRequest, NewConnection, ParsedConnection,
};

/// Builds a provider for a connection; lets an embedding app supply its own engine implementation.
pub type ProviderFactory =
    Arc<dyn Fn(&ConnectionSpec, culprit_core::ProviderReadContext) -> Result<Box<dyn Provider>> + Send + Sync>;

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
    auth_kind: culprit_core::AuthKind,
    provider: Arc<dyn culprit_auth::DatabaseTokenProvider>,
}

impl RegisteredTokenProvider {
    fn new(provider: Arc<dyn culprit_auth::DatabaseTokenProvider>) -> Result<Self> {
        let auth_kind = provider.auth_kind();
        if !auth_kind.uses_token_provider() {
            return Err(Error::invalid(culprit_core::t!("engine.credentials.invalid_profile")));
        }
        Ok(Self { auth_kind, provider })
    }

    pub(crate) fn auth_kind(&self) -> culprit_core::AuthKind {
        self.auth_kind.clone()
    }

    pub(crate) fn provider(&self) -> &dyn culprit_auth::DatabaseTokenProvider {
        self.provider.as_ref()
    }
}

/// Only an embedding placeholder can be replaced. Disabling the keychain is an
/// explicit startup choice, never the result of a failed key lookup.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecretBinding {
    Placeholder,
    Bound,
    KeychainDisabled,
}

pub struct Workspace {
    roster: Arc<culprit_core::Roster>,
    #[cfg(feature = "evidence")]
    warehouse: warehouse_connections::WarehouseConnections,
    paths: Paths,
    store: Store,
    saved: saved::SavedQueries,
    pending_imports: import::PendingImports,
    pending_discoveries: connection_preview::PendingPreview<store::StoredConnection>,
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
    #[cfg(feature = "collector")]
    qualification_bindings: Arc<qualification_bindings::QualificationBindings>,
}

impl Workspace {
    /// The person's workspace: `CULPRIT_HOME` or the usual config/data directories, secrets in the OS keychain (unless
    /// `CULPRIT_KEYCHAIN=off`).
    pub fn open(roster: Arc<culprit_core::Roster>) -> Result<Workspace> {
        let paths = Paths::resolve()?;
        let keychain = secrets::keychain_enabled();
        let secrets = secrets::store_for(keychain);
        if keychain
            && matches!(paths.config.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            redaction_ingress::RedactionIngress::initialize_new(&paths, secrets.as_ref())?;
        }
        let mut workspace = Self::open_existing(paths, secrets, roster)?;
        if !keychain {
            workspace.secret_binding = SecretBinding::KeychainDisabled;
        }
        Ok(workspace)
    }

    fn open_existing(paths: Paths, secrets: Arc<dyn SecretStore>, roster: Arc<culprit_core::Roster>) -> Result<Self> {
        // Folders older versions created with the default permissions. Only Culprit's own: the reports folder, and the
        // data and config folders when they are the default `…/culprit` ones (never a CULPRIT_HOME someone pointed
        // at a folder of their own).
        let reports_dir = paths.data.join("reports");
        let unreadable = || culprit_core::Error::invalid(culprit_core::t!("engine.workspace.unreadable"));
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
    pub fn open_in(dir: impl Into<std::path::PathBuf>, roster: Arc<culprit_core::Roster>) -> Workspace {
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
        roster: Arc<culprit_core::Roster>,
        secrets: Arc<dyn SecretStore>,
    ) -> Result<Workspace> {
        let config = dir.into();
        let paths = Paths { data: config.clone(), config };
        redaction_ingress::RedactionIngress::initialize_new(&paths, secrets.as_ref())?;
        Ok(Workspace::with_paths(paths, secrets, roster))
    }

    fn with_paths(paths: Paths, secrets: Arc<dyn SecretStore>, roster: Arc<culprit_core::Roster>) -> Workspace {
        let store = Store::new(&paths);
        let saved = saved::SavedQueries::new(&paths.config);
        #[cfg(feature = "evidence")]
        let warehouse = warehouse_connections::WarehouseConnections::new(paths.config.clone(), roster.clone());
        Workspace {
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
            #[cfg(feature = "collector")]
            qualification_bindings: Default::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn open_empty_in(dir: impl Into<std::path::PathBuf>, roster: Arc<culprit_core::Roster>) -> Workspace {
        let mut workspace = Self::open_in(dir, roster);
        workspace.authentication = credentials::AuthenticationRegistry::default();
        workspace
    }

    pub fn connection_service(&self) -> Connections<'_> {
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
            #[cfg(feature = "collector")]
            qualification_bindings: &self.qualification_bindings,
        }
    }

    pub fn report_service(&self) -> Reports<'_> {
        reporting::Reports {
            paths: &self.paths,
            store: &self.store,
            roster: &self.roster,
            checks: &self.extra_checks,
            secrets: (self.secret_binding != SecretBinding::KeychainDisabled).then_some(&self.secrets),
        }
    }

    pub fn execution_service(&self) -> Execution<'_> {
        execution::Execution { connections: self.connection_service(), reports: self.report_service() }
    }

    fn event_service(&self) -> event_context::Events<'_> {
        event_context::Events { connections: self.connection_service(), reports: self.report_service() }
    }

    /// Show Microsoft Entra ID device codes (the CLI prints them, the app opens a dialog). Without a handler, connections
    /// that need a sign-in fail with a hint instead of waiting for a person.
    pub fn with_sign_in_handler(self, handler: culprit_auth::SignInHandler) -> Workspace {
        culprit_auth::AuthenticationService::set_sign_in_handler(&self.authentication, Some(handler));
        self
    }

    /// Stop a device-code sign-in that is waiting for the person.
    pub fn cancel_sign_in(&self) {
        culprit_auth::AuthenticationService::cancel_sign_in(&self.authentication);
    }

    /// Forget device-code sign-ins: in-memory tokens and stored refresh tokens for every tenant the saved connections use.
    /// The Azure CLI's own login is untouched (`az logout`). Returns how many stored sign-ins were removed.
    pub fn sign_out(&self) -> Result<usize> {
        self.connection_service().sign_out()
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
        if self.connection_tokens.contains_key(connection) {
            return Err(Error::invalid(culprit_core::t!("engine.credentials.invalid_profile")));
        }
        let registered = RegisteredTokenProvider::new(provider)?;
        self.connection_tokens.insert(connection.into(), registered);
        Ok(self)
    }
    #[cfg(feature = "collector")]
    fn tokens_for(&self, connection: &str) -> Option<&RegisteredTokenProvider> {
        self.connection_tokens.get(connection).or(self.database_tokens.as_ref())
    }

    /// Keep passwords and sign-in tokens somewhere else (a vault, a test double).
    /// Only the placeholder from [`Self::open_in`] may be replaced, once.
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretStore>) -> Result<Workspace> {
        if self.secret_binding != SecretBinding::Placeholder {
            return Err(Error::invalid(culprit_core::t!("engine.credentials.invalid_profile")));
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
            return Err(Error::invalid(culprit_core::t!("engine.credentials.invalid_profile")));
        }
        let registered = RegisteredTokenProvider::new(credential)?;
        self.database_tokens = Some(registered);
        Ok(self)
    }

    pub fn roster(&self) -> &culprit_core::Roster {
        &self.roster
    }

    /// Share the same roster with another runtime composed by this host.
    pub fn shared_roster(&self) -> Arc<culprit_core::Roster> {
        self.roster.clone()
    }

    /// Resolve engine metadata before selecting a driver. A registration failure retains its original error.
    pub fn resolve_driver(
        &self,
        id: &culprit_core::EngineId,
    ) -> std::result::Result<(culprit_core::ResolvedEngine, ProviderRegistration), registry::DriverAdmissionError> {
        let engine = self.roster.resolve(id).map_err(registry::DriverAdmissionError::Refused)?;
        let registration = self.connection_service().selected_driver_registration(&engine.id())?;
        Ok((engine, registration))
    }

    /// Select a provider's native factory and static recipe catalog together. Registration is add-only and never
    /// inherits built-in declarations.
    pub fn with_provider(mut self, engine: EngineId, registration: ProviderRegistration) -> Result<Workspace> {
        let admitted = self.roster.require(&engine)?;
        if registration.engine() != &admitted.id() {
            return Err(culprit_core::EngineRefusal::InvalidSource.into());
        }
        if self.providers.iter().any(|(selected, _)| *selected == engine) {
            return Err(culprit_core::Error::invalid(culprit_core::t!("engine.registry.duplicate_provider")));
        }
        self.providers.push((engine, registration));
        Ok(self)
    }

    /// List the selected provider's validated declarations from saved metadata only, without resolving credentials,
    /// opening an SSH route, invoking a provider factory or making native requests. Empty means undeclared support.
    pub fn telemetry_recipes(&self, name: &str) -> Result<Vec<culprit_core::telemetry::RecipeDescriptor>> {
        self.connection_service().telemetry_recipes(name)
    }
    /// Selected source qualification metadata, without credentials, native connections or provider construction.
    pub fn telemetry_qualification_component(&self, name: &str) -> Result<Option<culprit_core::ComponentVersion>> {
        self.connection_service().qualification_component(name)
    }
    /// The caller must authenticate immutable artifact membership before asking the selected source's pure verifier.
    pub fn verify_telemetry_cost(
        &self,
        name: &str,
        receipt: &culprit_core::telemetry::RecipeCostReceipt,
        source: &culprit_core::telemetry::CollectionDescription,
        record: &culprit_core::telemetry::ExportedRecord,
    ) -> Result<bool> {
        self.connection_service().verify_telemetry_cost(name, receipt, source, record)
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

    /// Re-run the checks on a snapshot or report file, so improved checks apply to old scans and shared snapshots.
    pub fn analyze_file(&self, path: &std::path::Path) -> Result<Report> {
        self.report_service().analyze_file(path)
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Report directory for `name` (keyed by the saved connection's immutable ID when saved, or `name` for unsaved fixtures).
    pub fn connection_reports_dir(&self, name: &str) -> std::path::PathBuf {
        self.report_service().reports_dir(name)
    }

    /// Lint migration or DDL SQL offline against `name`'s latest saved snapshot, caching that snapshot per `Workspace`.
    pub fn lint_sql_for_connection(&self, name: &str, sql: &str) -> Result<Vec<culprit_core::Finding>> {
        Ok(self.lint_sql_with_owner(name, sql)?.map(|(_, findings)| findings).unwrap_or_default())
    }

    /// Keep the admitted snapshot owner with lint results, including standalone reports with no saved connection.
    pub fn lint_sql_with_owner(
        &self,
        name: &str,
        sql: &str,
    ) -> Result<Option<(culprit_core::ResolvedEngine, Vec<culprit_core::Finding>)>> {
        let connections = self.connection_service();
        let Some(route) = connections.optional_saved_route(name)? else {
            let reports = self.report_service();
            let directory = reports.standalone_reports_dir(name)?;
            let Some(summary) = self::reports::latest_summary(&directory, None) else {
                return Ok(None);
            };
            let mut snapshot = self::reports::decode_snapshot_in(
                &self::reports::report_path(&directory, &summary.id)?,
                Some(self.roster()),
            )?;
            reporting::resolve_snapshot(&snapshot, self.roster())?;
            snapshot.render_recorded_messages();
            let admitted = reporting::resolve_snapshot(&snapshot, self.roster())?;
            let findings = lint_sql_in(&admitted, sql)?;
            reports.standalone_reports_dir(name)?;
            return Ok(Some((admitted.engine(), findings)));
        };
        let directory = self.paths.reports_dir(&route.stored.id);
        connections.require_current_route(&route)?;
        let Some(summary) = self::reports::latest_summary(&directory, None) else {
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

    /// Immutable internal identifier for a saved connection.
    pub fn connection_id(&self, name: &str) -> Result<String> {
        Ok(self.store.get(name)?.id)
    }

    pub fn connections(&self) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().connections()
    }

    pub fn connection(&self, name: &str) -> Result<ConnectionInfo> {
        self.connection_service().connection(name)
    }

    /// Read the statements from this log on every scan of `name` (`None` stops). The file must exist; it is kept as an
    /// absolute path, so a scan from any directory finds it.
    /// It must hold statements in a format Culprit reads, so a wrong file (or one the framework writes without SQL) is
    /// said now rather than at the next scan. `None` stops reading one, and stops looking for one too.
    pub fn set_query_log(&self, name: &str, path: Option<&std::path::Path>) -> Result<ConnectionInfo> {
        self.connection_service().set_query_log(name, path)
    }

    /// Where to look for a connection's query log: beside the log it reads, else beside its database file (the app's
    /// file picker starts there). `None` for a connection with neither.
    pub fn query_log_folder(info: &ConnectionInfo) -> Option<std::path::PathBuf> {
        connection::Connections::query_log_folder(info)
    }

    /// Update a saved connection's security without changing its identity or credentials.
    pub fn set_connection_settings(&self, name: &str, settings: &ConnectionSettings) -> Result<ConnectionInfo> {
        self.connection_service().set_connection_settings(name, settings)
    }

    /// Test the draft security policy with saved credentials, without saving or scanning.
    pub async fn test_connection_settings(
        &self,
        name: &str,
        settings: &ConnectionSettings,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.connection_service().test_connection_settings(name, settings, observation).await
    }

    pub fn add_connection(&self, new: NewConnection) -> Result<ConnectionInfo> {
        self.connection_service().add_connection(new)
    }

    /// Replace a connection and retire its reports. Return a warning if its password may still be in the keychain.
    pub fn replace_connection(&self, new: NewConnection) -> Result<(ConnectionInfo, Option<String>)> {
        self.connection_service().replace_connection(new)
    }

    /// Store the password for a password-authenticated connection in the OS keychain.
    pub fn set_password(&self, name: &str, password: &culprit_core::Secret) -> Result<ConnectionInfo> {
        self.connection_service().set_password(name, password)
    }

    /// Remove a connection. After the metadata commit, return the report retirement result and password cleanup warning.
    pub fn remove_connection(&self, name: &str) -> Result<ConnectionRemoval> {
        self.connection_service().remove_connection(name)
    }

    /// Mark a connection production, staging, development or local. Production refuses session kills and asks before
    /// anything that changes data.
    pub fn set_environment(&self, name: &str, environment: Environment) -> Result<ConnectionInfo> {
        self.connection_service().set_environment(name, environment)
    }

    /// Set or remove SSH routing without changing the database endpoint, authentication or stored credentials.
    pub fn set_ssh(&self, name: &str, ssh: Option<SshConfig>) -> Result<ConnectionInfo> {
        self.connection_service().set_ssh(name, ssh)
    }

    /// Test an SSH draft with the saved database credentials, without changing the saved route or scanning.
    pub async fn test_ssh(
        &self,
        name: &str,
        ssh: Option<SshConfig>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.connection_service().test_ssh(name, ssh, observation).await
    }

    /// Rename (re-alias) a connection, carrying its keychain secret and report history along.
    pub fn rename_connection(&self, old: &str, new: &str) -> Result<ConnectionInfo> {
        self.connection_service().rename_connection(old, new)
    }

    /// Azure SQL and Azure Database for PostgreSQL / MySQL flexible-server databases the signed-in Azure CLI account can see,
    /// marked with the saved connection that already points at each. At most 20 matches are returned;
    /// `has_more` and `warnings` say when the inventory was not exhausted.
    pub async fn discover_azure(&self, terms: &[String]) -> Result<DiscoveryResult> {
        self.connection_service().discover_azure(terms).await
    }

    /// RDS instances and Aurora clusters the signed-in AWS CLI can see (all enabled regions when `regions` is empty).
    /// Returns at most 20 matches, with completeness metadata, without buffering the whole inventory.
    pub async fn discover_aws(&self, regions: &[String], terms: &[String]) -> Result<DiscoveryResult> {
        self.connection_service().discover_aws(regions, terms).await
    }

    /// Issue desktop selections for this cloud search, replacing the previous discovery preview.
    pub fn preview_discoveries(&self, mut result: DiscoveryResult) -> Result<DiscoveryResult> {
        self.connection_service().publish_discoveries(&self.pending_discoveries, &mut result.items)?;
        Ok(result)
    }

    /// Save selected rows from the currently published cloud search.
    pub fn add_reviewed_discoveries(&self, items: &[ImportSelection]) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().add_reviewed_discoveries(&self.pending_discoveries, items)
    }

    /// Save a discovered database. Azure SQL: Entra ID. Azure flexible servers: Entra ID when the server allows it, otherwise
    /// the admin login with its password set later. AWS: IAM when the instance allows it, otherwise password auth with the
    /// password set later (`set_password`). Nothing secret is stored here.
    pub fn add_discovered(&self, d: &DiscoveredDatabase) -> Result<ConnectionInfo> {
        self.connection_service().add_discovered(d)
    }

    /// Save a trusted discovery selection in one transaction after preparing every row.
    pub fn add_discoveries<'a>(
        &self,
        items: impl IntoIterator<Item = &'a DiscoveredDatabase>,
    ) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().add_discoveries(items)
    }

    /// Connections other tools on this machine keep (all tools when `source` is `None`), marked with the saved connection that
    /// already points at the same database. Reads metadata only; never passwords.
    pub fn import_candidates(&self, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        self.connection_service().import_candidates(source)
    }

    /// Connections in one file another tool wrote (`settings.json`, `data-sources.json`, `dataSources.xml`).
    pub fn import_file(&self, path: &std::path::Path, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        self.connection_service().import_file(path, source)
    }

    /// Save imported connections. All are checked before any is written; password connections ask for their password later.
    pub fn import_connections(&self, items: &[ImportCandidate]) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().import_connections(items)
    }

    /// Issue selection identifiers for the desktop's current import preview.
    pub fn preview_import_candidates(&self, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        self.pending_imports.publish_scan(self.connection_service().prepared_import_candidates(source)?)
    }

    /// Save only data issued in the desktop preview, with the user's alias and environment choices.
    pub fn import_reviewed_connections(&self, requests: &[ImportRequest]) -> Result<Vec<ConnectionInfo>> {
        self.pending_imports.save(requests, |rows, retire| self.connection_service().save_reviewed_rows(rows, retire))
    }

    pub fn begin_provider_read(
        &self,
        kind: culprit_core::ProviderReadKind,
    ) -> Result<culprit_core::ProviderReadObservation> {
        culprit_core::ProviderReadObservation::begin(culprit_admission::observation_identity()?.observation_id, kind)
    }
    pub async fn probe(
        &self,
        name: &str,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.connection_service().probe(name, observation).await
    }
    pub async fn test_connection(
        &self,
        new: &NewConnection,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.connection_service().test_connection(new, observation).await
    }
    pub async fn scan(
        &self,
        name: &str,
        options: &SnapshotOptions,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        self.scan_with_log(name, options, None, observation).await
    }
    pub async fn scan_with_log(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        let call = Box::pin(self.scan_observation(name, options, query_log, None, observation)).await?;
        Ok(call.map(|reports| reports.requested))
    }
    pub async fn scan_populations(
        &self,
        name: &str,
        options: &SnapshotOptions,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<PopulationReports>> {
        Box::pin(self.scan_observation(name, options, None, None, observation)).await
    }
    async fn scan_observation(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        captured: Option<scan::CapturedScanEvidence>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<PopulationReports>> {
        observation.require_kind(culprit_core::ProviderReadKind::Scan)?;
        let route = self.connection_service().saved_route(name)?;
        Box::pin(self.scan_observation_on(&route, options, query_log, captured, observation)).await
    }

    #[cfg(test)]
    pub(crate) async fn scan_on(
        &self,
        route: &connection::SavedRoute,
        options: &SnapshotOptions,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        let call = Box::pin(self.scan_observation_on(route, options, None, None, observation)).await?;
        Ok(call.map(|reports| reports.requested))
    }

    pub(crate) async fn scan_observation_on(
        &self,
        route: &connection::SavedRoute,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        captured: Option<scan::CapturedScanEvidence>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<PopulationReports>> {
        Box::pin(self.scan_observation_and_route(route, options, query_log, captured, observation)).await?.0
    }

    pub(crate) async fn scan_observation_and_route(
        &self,
        route: &connection::SavedRoute,
        options: &SnapshotOptions,
        query_log: Option<&std::path::Path>,
        captured: Option<scan::CapturedScanEvidence>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<(Result<culprit_core::ProviderCall<PopulationReports>>, connection::SavedRoute)> {
        observation.require_kind(culprit_core::ProviderReadKind::Scan)?;
        let options = provider_reads::scan_options(options)?;
        let options = options.as_ref();
        let connections = self.connection_service();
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
            let scan = scan::Scan::begin(report_dir, &self.extra_checks, &self.roster, engine);
            let mut operation = connections.source_operation_on(route, observation).await?;
            let opened = connections.normal_provider_on(route, engine, operation.observation()).await;
            let provider = match opened {
                Ok(provider) => provider,
                Err(error) => {
                    let settled =
                        operation.finish_call(Err(error), culprit_core::telemetry::SourceShutdown::Quiescent).await;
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
                let acquisition = connections.forget_rejected_on(
                    name,
                    Some(route),
                    provider.acquire_populations(name, options).await,
                )?;
                ensure_source_quiet(provider.as_ref())?;
                let log = query_log.map(|path| scan::QueryLog { path, discovered: found.is_some() });
                let authorize = || connections.require_current_route(route);
                authorize()?;
                scan.collect_inputs(provider.as_ref(), acquisition, name, options, log, &authorize).await
            }
            .await;
            let call = operation.finish_call(result, provider.source_shutdown()).await;
            drop(provider);
            connections.require_current_route(route)?;
            let (result, finalization, acquisition) = call.into_parts();
            let result = result.ok_or_else(|| culprit_core::telemetry::DeliveryProblem::Integrity.error())?;
            let mut collected = match result {
                Ok(collected) => collected,
                Err(error) => {
                    return Ok(culprit_core::ProviderCall::completed(Err(error), finalization, acquisition));
                }
            };
            if let Err(error) = &finalization {
                return Ok(culprit_core::ProviderCall::unmaterialized_after_finalization(error.clone(), acquisition));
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
                    crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, self.cloud.posture(&connection))
                        .await;
                collected.attach_cloud_posture(posture);
            }
            connections.require_current_route(route)?;
            let completed = collected
                .finish(connections.durable_routes(), route.clone(), self.paths.config.clone(), self.secrets.clone())
                .await;
            connections.require_current_route(route)?;
            Ok(culprit_core::ProviderCall::completed(completed, finalization, acquisition))
        }
        .await;
        Ok((outcome, route.clone()))
    }

    /// The newest saved report, or the newest one scanned with a window of `window_minutes` when given, read the way a
    /// scan taken now would read the same data ([`Workspace::analyze_file`]).
    pub fn latest_report(&self, name: &str, window_minutes: Option<u32>) -> Result<Option<Report>> {
        self.report_service().latest_report_with_secrets(name, window_minutes, Some(self.secrets.as_ref()))
    }

    /// Read the saved report for one exact requested execution population, independently of the default scan cache.
    pub fn latest_population_report(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<Report>> {
        self.report_service().latest_population_report(name, window_minutes, population)
    }

    /// Re-analyze this connection's exact saved input; never substitute a latest report from another selection.
    pub fn report_at(&self, name: &str, report_id: &str) -> Result<Report> {
        self.report_service().report_at_with_secrets(name, report_id, Some(self.secrets.as_ref()))
    }

    /// Recheck the file and select an item before admitting any unused original collection.
    pub fn select_from_file<T>(
        &self,
        path: &std::path::Path,
        select: impl FnOnce(crate::ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        self.report_service().select_from_file(path, select)
    }

    /// Recheck the latest saved report for the requested window and select an item.
    pub fn select_from_latest<T>(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        select: impl FnOnce(crate::ReportSelection<'_>) -> Result<T>,
    ) -> Result<Option<(Report, T)>> {
        self.report_service().select_from_latest(name, window_minutes, select)
    }

    /// Recheck the exact saved report and select an item.
    pub fn select_from_report_at<T>(
        &self,
        name: &str,
        report_id: &str,
        select: impl FnOnce(crate::ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        self.report_service().select_from_report_at(name, report_id, select)
    }

    /// The newest saved snapshot for `name`, without re-parsing execution plans or re-running the check pipeline.
    pub fn latest_snapshot(&self, name: &str) -> Result<Option<culprit_core::SnapshotDraft>> {
        self.report_service().latest_snapshot(name)
    }

    pub fn report_history(&self, name: &str) -> Result<Vec<ReportSummary>> {
        self.report_service().report_history(name)
    }

    /// The digest of a scan: `report` (a report or snapshot file) or the connection's latest saved scan, compared with
    /// `since` (a file) or the saved scan before it. Both are re-checked with the current checks, so a finding means
    /// the same thing on each side. `top` caps each list; `top_queries` is how many of the heaviest queries it lists.
    pub fn digest(
        &self,
        name: Option<&str>,
        report: Option<&std::path::Path>,
        since: Option<&std::path::Path>,
        top: usize,
        top_queries: usize,
    ) -> Result<culprit_core::Digest> {
        self.report_service().digest(name, report, since, top, top_queries)
    }

    /// The index advisor's plan for a connection, from its latest saved report re-checked with the current checks (so
    /// advice from an older report still links to today's findings).
    pub fn index_advice(&self, name: &str) -> Result<culprit_core::IndexAdvice> {
        self.report_service().index_advice(name)
    }

    /// The index advisor's plan for a report already in hand (a saved file, a fixture).
    /// Re-check an independently supplied report before giving index advice.
    pub fn index_advice_for_in(&self, report: Report) -> Result<culprit_core::IndexAdvice> {
        self.report_service().index_advice_for_in(report)
    }

    /// Advice for the exact scan displayed by a client, including its workload window. Never falls back to a
    /// different scan; ids must belong to this connection's report directory.
    pub fn index_advice_at(&self, name: &str, report_id: &str) -> Result<culprit_core::IndexAdvice> {
        self.report_service().index_advice_at(name, report_id)
    }

    /// The dashboard for a connection's latest report (the one scanned with a window of `window_minutes`, when given).
    /// With `live`, sessions are read once too; if that fails, the "right now" tile says why and the rest still comes
    /// back.
    pub async fn dashboard(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        live: bool,
    ) -> Result<culprit_core::Dashboard> {
        self.execution_service().dashboard(name, window_minutes, live).await
    }

    /// The dashboard for the report already displayed by the caller, even if a newer scan was saved in the meantime.
    pub fn dashboard_for_report(&self, name: &str, report_id: &str) -> Result<culprit_core::Dashboard> {
        self.execution_service().dashboard_for_report(name, report_id)
    }

    /// Select the saved dashboard and issue the binding used for its live refresh.
    pub fn select_dashboard(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
    ) -> Result<(culprit_core::Dashboard, Option<String>)> {
        let execution = self.execution_service();
        let Some(route) = execution.connections.optional_saved_route(name)? else {
            // The desktop also displays reports left by an offline replay.
            if report_id.is_some() {
                return Err(store::connection_not_found(name));
            }
            let report = self.latest_report(name, window_minutes)?.ok_or_else(|| reporting::no_saved_report(name))?;
            let mut dashboard = dashboard_report_in(&resolve_report(&report, self.roster())?)?;
            dashboard.connection = name.into();
            return Ok((dashboard, None));
        };
        let dashboard = execution.dashboard_selected(&route, report_id, window_minutes)?;
        let binding = self.dashboard_bindings.issue(&route, &dashboard)?;
        Ok((dashboard, Some(binding)))
    }

    /// Refresh sessions for the exact saved report and connection associated with the display binding.
    pub async fn dashboard_live(
        &self,
        name: &str,
        report_id: &str,
        binding: &str,
    ) -> Result<culprit_core::DashboardLive> {
        self.execution_service().dashboard_live(name, report_id, binding, &self.dashboard_bindings).await
    }

    /// What differs between the latest scans of two connections: tables, columns, indexes, settings, version.
    pub fn drift(&self, a: &str, b: &str) -> Result<Drift> {
        self.report_service().drift(a, b)
    }

    /// Explain without running the statement, or measure it with Analyze. Production measurements only run proven reads.
    pub async fn explain(&self, name: &str, sql: &str, mode: ExplainMode, confirmed: bool) -> Result<Plan> {
        self.execution_service().explain(name, sql, mode, confirmed).await
    }

    /// Estimated plan of `sql` with one or more virtual indexes (`CREATE INDEX ...`) in planner memory (`hypopg`).
    pub async fn explain_hypothetical(&self, name: &str, sql: &str, indexes: &[String]) -> Result<Plan> {
        self.execution_service().explain_hypothetical(name, sql, indexes).await
    }

    /// Compare a statement's current estimated plan against its estimated plan with one or more virtual indexes
    /// (`CREATE INDEX ...`) in planner memory (`hypopg`), returning both plans, their structural diff, and whether
    /// the virtual index was chosen.
    pub async fn verify_index(
        &self,
        name: &str,
        sql: &str,
        indexes: &[String],
    ) -> Result<culprit_plans::HypotheticalIndexVerification<culprit_core::AnyNativePlan>> {
        self.execution_service().verify_index(name, sql, indexes).await
    }

    /// The actual plan of a query's last run as the engine kept it (SQL Server 2019+ with LAST_QUERY_PLAN_STATS).
    /// Never runs the query; other engines say why they can't and how to measure it instead.
    pub async fn last_actual_plan(&self, name: &str, query_id: &str, plan_id: Option<&str>) -> Result<Plan> {
        self.execution_service().last_actual_plan(name, query_id, plan_id).await
    }

    pub async fn last_actual_plan_at(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<Plan> {
        self.execution_service().last_actual_plan_at(name, query_id, plan_id, report_id).await
    }

    /// How far along a session's running statement is: per-operator progress on SQL Server, the estimated plan with
    /// elapsed time and command/stage progress on Postgres and MySQL. Reads only; works on production too.
    pub async fn query_progress(
        &self,
        name: &str,
        session: &str,
        with_plan: bool,
    ) -> Result<culprit_core::QueryProgress> {
        self.execution_service().query_progress(name, session, with_plan).await
    }

    /// A plan for a query from the latest report: the stored plan when the engine keeps them (Query Store), otherwise an
    /// estimated plan of the query text. Never executes the statement.
    pub async fn query_plan(&self, name: &str, query_id: &str, plan_id: Option<&str>) -> Result<Plan> {
        self.execution_service().query_plan(name, query_id, plan_id).await
    }

    /// Fetch a plan using the exact report/window the caller is displaying.
    pub async fn query_plan_at(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<Plan> {
        self.execution_service().query_plan_at(name, query_id, plan_id, report_id).await
    }

    /// Where the latest scan's database time went, by wait category, with the queries behind each. `None` when the scan
    /// recorded no waits (PostgreSQL without track_io_timing, logins that can't read wait statistics).
    pub fn waits(&self, name: &str, window_minutes: Option<u32>) -> Result<Option<culprit_core::WaitsReport>> {
        self.report_service().waits(name, window_minutes)
    }

    /// Where the displayed scan's database time went (`report_id` when given, otherwise `latest_report` for `window_minutes`).
    pub fn waits_for(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
    ) -> Result<Option<culprit_core::WaitsReport>> {
        self.report_service().waits_for(name, window_minutes, report_id)
    }

    /// What the server waits on right now: a sample `seconds` long (capped at 60). Reads statistics views only.
    pub async fn wait_sample(&self, name: &str, seconds: u32) -> Result<culprit_core::WaitSample> {
        self.execution_service().wait_sample(name, seconds).await
    }

    /// Sessions, blocking and waits, plus what Live may do to other sessions here (nothing on production).
    pub async fn live(&self, name: &str) -> Result<LiveState> {
        self.execution_service().live(name).await
    }

    /// Recent deadlocks on `name` (newest first, explained), with fixes linked to the latest report's findings.
    pub async fn deadlocks(&self, name: &str, since_hours: f64) -> Result<DeadlockReport> {
        self.execution_service().deadlocks(name, since_hours).await
    }

    /// What changed between two periods: each query's runs and time per run before and after, judged with the same
    /// rules everywhere. Query Store answers from its own intervals (any period it still keeps); sources that only keep
    /// running totals answer from Culprit's saved scans, so periods snap to the scans nearest to what was asked.
    pub async fn changes(&self, name: &str, request: &changes::ChangeRequest) -> Result<culprit_core::Changes> {
        self.event_service().changes(name, request).await
    }

    /// What changed around a connection over a period, oldest first: marks, schema, index and settings changes,
    /// restarts, upgrades and, for cloud databases, throttling. Reads saved scans and the cloud CLI; never the database.
    pub async fn events(&self, name: &str, request: &EventsRequest) -> Result<EventLog> {
        self.event_service().events(name, request).await
    }

    /// Put a moment on a connection's timeline (a deploy, a migration) so charts and What changed line queries up with it.
    pub fn mark(&self, name: &str, text: &str, at: Option<&str>, by: &str) -> Result<marks::Mark> {
        self.event_service().mark(name, text, at, by)
    }

    pub fn marks(&self, name: &str) -> Result<Vec<marks::Mark>> {
        self.event_service().marks(name)
    }

    pub fn unmark(&self, name: &str, id: &str) -> Result<marks::Mark> {
        self.event_service().unmark(name, id)
    }

    /// What the cloud measured for a connection's server (CloudWatch, Azure Monitor) and when it held the server back,
    /// through the person's own `aws` / `az` sign-in. Cached for a few minutes.
    pub async fn cloud(&self, name: &str, request: &EventsRequest) -> Result<culprit_core::CloudSignals> {
        self.event_service().cloud(name, request).await
    }

    /// Cancel another session's statement or end the session. Refused on production connections, whatever the caller says.
    pub async fn interrupt_session(&self, request: &SessionActionRequest) -> Result<SessionActionOutcome> {
        self.execution_service().interrupt_session(request).await
    }

    /// One-call consent for a caller that submits the route, statement and approval together.
    /// A caller that shows a question first must use the route-bound approval API.
    /// Run a statement. Reads (as Culprit's classifier proves them) run in a read-only transaction and never ask.
    /// Anything else commits; on production only when the person confirmed it, otherwise this returns
    /// `ConfirmationRequired` with what the statement does, for the question to ask.
    pub async fn run(&self, name: &str, sql: &str, limit: usize, confirmed: bool) -> Result<ResultSet> {
        self.execution_service().run_with_immediate_consent(name, sql, limit, confirmed, Ok).await
    }

    /// Run a statement that must only read (agents, previews, the editor's reads). Refused unless Culprit's classifier
    /// proves it reads; Postgres and MySQL run it in a read-only transaction, and SQL Server, which has none, inside a
    /// transaction that is always rolled back.
    pub async fn run_read(&self, name: &str, sql: &str, limit: usize) -> Result<ResultSet> {
        self.execution_service().run_read(name, sql, limit).await
    }

    /// An explicitly requested table read, with a predicate and column ordering, always under the read-only policy.
    pub async fn preview_table(
        &self,
        name: &str,
        options: &culprit_core::TablePreviewOptions,
    ) -> Result<culprit_core::TablePreview> {
        self.execution_service().preview_table(name, options).await
    }

    /// Databases, tables, views and columns for editor completion, read live through the read-only run path.
    pub async fn catalog(&self, name: &str) -> Result<catalog::Catalog> {
        self.execution_service().catalog(name).await
    }

    pub fn saved_queries(&self) -> Result<Vec<saved::SavedQuery>> {
        self.saved.list()
    }

    pub fn saved_query(&self, name: &str) -> Result<saved::SavedQuery> {
        self.saved.get(name)
    }

    pub fn save_query(&self, query: saved::SaveQuery) -> Result<saved::SavedQuery> {
        self.saved.put(query)
    }

    pub fn delete_saved_query(&self, name: &str) -> Result<()> {
        self.saved.delete(name)
    }

    /// Run a saved query on `connection` (default: the one it was saved for), with the same rules as `run`.
    pub async fn run_saved(
        &self,
        name: &str,
        connection: Option<&str>,
        limit: usize,
        confirmed: bool,
    ) -> Result<ResultSet> {
        let query = self.saved.get(name)?;
        let target = connection.map(str::to_string).or(query.connection.clone()).ok_or_else(|| {
            Error::invalid(culprit_core::t!("engine.workspace.query_without_connection", name = &query.name))
                .with_hint(culprit_core::t!("engine.workspace.query_without_connection_hint"))
        })?;
        self.execution_service()
            .run_with_immediate_consent(&target, &query.sql, limit, confirmed, |result| {
                self.saved.touch(&query.name)?;
                Ok(result)
            })
            .await
    }

    /// Record that a saved query ran (the editor runs the text itself).
    pub fn saved_query_ran(&self, name: &str) -> Result<()> {
        self.saved.touch(name)
    }
}

/// Compare two reports with each side interpreted under its admitted owner.
pub fn drift_reports_in(a: &Report, b: &Report, roster: &culprit_core::Roster) -> Result<Drift> {
    let a_scope = resolve_report(a, roster)?;
    let b_scope = resolve_report(b, roster)?;
    reporting::drift_reports_in(&a_scope, &b_scope)
}

/// The dashboard of an admitted report, without a live read.
pub fn dashboard_report_in(report: &culprit_core::ResolvedReport<'_>) -> Result<culprit_core::Dashboard> {
    let (engine, plans) = reporting::scope(report.snapshot().engine(), report.snapshot().roster());
    culprit_core::analysis::dashboard_with_policies(report.wire(), engine, plans, report.policies())
}

/// Explain waits with the snapshot's admitted policy.
pub fn explain_waits_in(snapshot: &culprit_core::ResolvedSnapshot<'_>) -> Option<culprit_core::WaitsReport> {
    culprit_core::analysis::waits::explain_in(snapshot.wire(), culprit_core::EngineAccess::admitted(snapshot.engine()))
}

/// A finding brief with the report's policy and each captured plan's own policy.
pub fn agent_brief_in(report: &culprit_core::ResolvedReport<'_>, finding: &culprit_core::Finding) -> Result<String> {
    culprit_core::analysis::agent_brief_in(report, finding)
}

/// Index advice for a report that has already been checked.
pub fn index_advice_in(report: &culprit_core::ResolvedReport<'_>) -> Result<culprit_core::IndexAdvice> {
    let (engine, plans) = reporting::scope(report.snapshot().engine(), report.snapshot().roster());
    culprit_core::analysis::index_advice_in(report.wire(), engine, plans)
}

/// Native replication facts are explained without I/O; the limit bounds presentation, not evidence examination.
pub fn explain_replication(
    snapshot: &culprit_core::telemetry::ReplicationSnapshot,
    read_complete: bool,
    max_entries: usize,
) -> culprit_core::Result<culprit_core::ReplicationReport> {
    culprit_core::analysis::replication::explain_bounded(snapshot, read_complete, max_entries)
}

/// Explain retained cache entries under the same namespace policy as snapshot analysis, without native I/O.
pub fn explain_completed_spills(
    snapshot: &culprit_core::SnapshotDraft,
) -> Result<Option<culprit_core::CompletedSpillReport>> {
    culprit_core::analysis::completed_spills::explain_snapshot(snapshot)
}

/// Reword original connection/session counter evidence from a snapshot without credentials, source or archive I/O.
pub fn explain_connection_outcomes(
    snapshot: &culprit_core::SnapshotDraft,
) -> Result<Option<culprit_core::ConnectionOutcomeReport>> {
    culprit_core::analysis::connection_outcomes::explain_snapshot(snapshot)
}

/// Reword retained configuration points under the same namespace policy without source or archive I/O.
pub fn explain_configured_log_rates(
    snapshot: &culprit_core::SnapshotDraft,
) -> Result<Option<culprit_core::ConfiguredLogRateReport>> {
    culprit_core::analysis::configured_log_rates::explain_snapshot(snapshot)
}

/// Reword retained page-server runtime facts without provider, credential, archive or definition reads.
pub fn explain_page_server_reads(
    snapshot: &culprit_core::SnapshotDraft,
) -> Result<Option<culprit_core::page_server_read_report::PageServerReadReport>> {
    culprit_core::analysis::page_server_reads::explain_snapshot(snapshot)
}

/// Explain a supplied focused Activity frame without I/O. Receipt consistency is checked here; the caller owns
/// archive authentication. This base API introduces no collector, credential or warehouse dependency.
pub fn explain_blocking(
    source: &culprit_core::telemetry::CollectionDescription,
    rows: &[culprit_core::telemetry::ActivityFrameRow<'_>],
    read_complete: bool,
    roster: &culprit_core::Roster,
) -> Result<culprit_core::BlockingReport> {
    culprit_core::analysis::focused_blocking::explain_in_roster(source, rows, read_complete, roster)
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

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod capture_fixtures;

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod fixture_admission;

#[cfg(all(test, feature = "evidence"))]
pub(crate) fn capture_fixture_roster() -> std::sync::Arc<culprit_core::Roster> {
    std::sync::Arc::new(culprit_portable_roster::builtin_roster())
}

#[cfg(test)]
mod tests;

fn ensure_source_quiet(provider: &dyn culprit_core::Provider) -> culprit_core::Result<()> {
    if provider.source_shutdown() == culprit_core::telemetry::SourceShutdown::Unconfirmed {
        return Err(culprit_core::telemetry::CollectionStop::CancellationUnconfirmed.error());
    }
    Ok(())
}

/// One selected scan table's recorded temporal configuration; no cleanup or parent inference.
pub fn explain_table_temporal(
    snapshot: &culprit_core::SnapshotDraft,
    table: &culprit_core::TableStat,
) -> culprit_core::Result<Option<culprit_core::TableTemporalReport>> {
    culprit_core::analysis::table_catalog::temporal_for_tables(snapshot, std::slice::from_ref(table))
}

/// One selected scan table's informational native full-text catalog details.
pub fn explain_table_full_text(
    snapshot: &culprit_core::SnapshotDraft,
    table: &culprit_core::TableStat,
) -> culprit_core::Result<Option<culprit_core::TableFullTextReport>> {
    culprit_core::analysis::table_catalog::full_text_for_tables(snapshot, std::slice::from_ref(table))
}

pub use local_captures::LocalManagedInstanceResources;

/// One current index's original catalog child, qualified by the same pure interpreter as retained originals.
pub fn explain_index_configuration(
    snapshot: &culprit_core::SnapshotDraft,
    index: &culprit_core::IndexStat,
) -> culprit_core::Result<Option<culprit_core::IndexConfigurationReport>> {
    culprit_core::analysis::index_configuration::explain_index(snapshot, index)
}
pub fn explain_heap_configuration(
    snapshot: &culprit_core::SnapshotDraft,
    table: &culprit_core::TableStat,
) -> culprit_core::Result<Option<culprit_core::IndexConfigurationReport>> {
    culprit_core::analysis::index_configuration::explain_heap(snapshot, table)
}

pub use local_captures::LocalIncidentHistory;
mod provider_reads;
pub use provider_reads::{
    explain_provider_acquisition, present_probe_attempt, project_probe_attempt, project_probe_attempt_in,
    project_scan_attempt,
};

#[cfg(feature = "evidence")]
pub mod evidence;
#[cfg(feature = "evidence")]
pub use crate::evidence::{
    BuiltinWarehouseReplies, WarehouseArtifactsTask, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader,
    WarehouseIncidentTask, WarehouseResourcesTask, WarehouseWindowTask,
};
pub use culprit_admission::recovery_config;
#[cfg(feature = "evidence")]
mod warehouse_connections;

pub mod plan_io;
