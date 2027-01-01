use super::*;
use crate::{NewConnection, Provider, ProviderReads, ProviderRegistration, TelemetryProvider, TelemetryRequest};
use culprit_auth::{AuthenticationInput, DatabaseAuthentication, DatabaseCredential};
use culprit_core::LiveState;
use culprit_core::telemetry::NativeDataset;
use culprit_model::Secret;
use culprit_model::{
    AuthKind, EngineId, Environment, ServerInfo,
    error::Error,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_model::{
    error::{ErrorCode, ErrorDetail, Result},
    error_detail::{CollectionStop, OutboxProblem},
    plan::digest,
    valid_digest,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::request_work::page_waits::capture::{ActivityRequestSelector, AskedRequests};
use culprit_native_collector::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    fleet::FleetSourceAdmission,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::{ConnectionSpec, SshConfig};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, OutboxLimits, SourceShutdown, SourceWorkState,
    TelemetryStream,
    collector_fleet::IntervalDiscoveryRequest,
    query_definitions::seen::{SeenStatement, SeenStatements},
    recipes::WhenBusy,
};
use std::{collections::BTreeMap, sync::Mutex, time::Duration};
use tokio::{sync::Notify, time::Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
struct SavedRoute {
    engine: Option<EngineId>,
    host: String,
    port: Option<u16>,
    database: Option<String>,
    user: Option<String>,
    auth: AuthKind,
    options: BTreeMap<String, String>,
    ssh: Option<SshConfig>,
}
impl From<&ConnectionSpec> for SavedRoute {
    fn from(spec: &ConnectionSpec) -> Self {
        Self {
            engine: spec.engine.clone(),
            host: spec.host.clone(),
            port: spec.port,
            database: spec.database.clone(),
            user: spec.user.clone(),
            auth: spec.auth.clone(),
            options: spec.options.clone(),
            ssh: spec.ssh.clone(),
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
struct AuthenticationRoute {
    engine: EngineId,
    host: String,
    port: Option<u16>,
    user: Option<String>,
    auth: AuthKind,
    region: Option<String>,
    tenant: Option<String>,
    client_id: Option<String>,
    login: Option<String>,
}

impl From<AuthenticationInput<'_>> for AuthenticationRoute {
    fn from(input: AuthenticationInput<'_>) -> Self {
        Self {
            engine: input.request.engine.id(),
            host: input.request.host.into(),
            port: input.request.port,
            user: input.request.username.map(str::to_string),
            auth: input.kind,
            region: input.request.region.map(str::to_string),
            tenant: input.options.tenant.map(str::to_string),
            client_id: input.options.client_id.map(str::to_string),
            login: input.options.login.map(str::to_string),
        }
    }
}

#[derive(Default)]
struct Boundaries {
    authentication: AtomicU32,
    secret_accesses: AtomicU32,
    factories: AtomicU32,
    sources: AtomicU32,
    descriptions: AtomicU32,
    closes: AtomicU32,
    authenticated: AtomicU32,
    hold_authentication: std::sync::atomic::AtomicBool,
    active_authentication: std::sync::atomic::AtomicBool,
    authentication_failure: std::sync::atomic::AtomicBool,
    unconfirmed_shutdown: std::sync::atomic::AtomicBool,
    refused: std::sync::atomic::AtomicBool,
    obstruct_manifest_on_close: Mutex<Option<std::path::PathBuf>>,
    entered: Notify,
    release: Notify,
    requests: Mutex<Vec<AuthenticationRoute>>,
    constructed: Mutex<Vec<SavedRoute>>,
    statements: Mutex<Option<Arc<dyn SeenStatements>>>,
    when_busy: Mutex<Vec<WhenBusy>>,
}
struct AuthenticationOwner(Arc<Boundaries>);
impl Drop for AuthenticationOwner {
    fn drop(&mut self) {
        self.0.active_authentication.store(false, Ordering::SeqCst);
    }
}
struct Credentials(Arc<Boundaries>);
#[async_trait::async_trait]
impl DatabaseAuthentication for Credentials {
    fn auth_kind(&self) -> AuthKind {
        AuthKind::ENTRA
    }
    async fn credential(
        &self,
        input: AuthenticationInput<'_>,
        _: &dyn culprit_auth::SecretStore,
    ) -> Result<DatabaseCredential> {
        self.0.authentication.fetch_add(1, Ordering::SeqCst);
        self.0.requests.lock().unwrap().push(AuthenticationRoute::from(input));
        self.0.active_authentication.store(true, Ordering::SeqCst);
        let _owner = AuthenticationOwner(self.0.clone());
        self.0.entered.notify_one();
        if self.0.hold_authentication.load(Ordering::SeqCst) {
            self.0.release.notified().await;
        }
        if self.0.authentication_failure.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorCode::PermissionDenied, "fixture authentication rejected"));
        }
        self.0.authenticated.fetch_add(1, Ordering::SeqCst);
        Ok(DatabaseCredential { token: "admission-fixture-private-token".into(), username: None })
    }
}
struct UnusedSecrets(Arc<Boundaries>);
impl culprit_auth::SecretStore for UnusedSecrets {
    fn get(&self, _: &str) -> Result<Option<Secret>> {
        self.touched()
    }
    fn set(&self, _: &str, _: &Secret) -> Result<()> {
        self.touched()
    }
    fn delete(&self, _: &str) -> Result<()> {
        self.touched()
    }
    fn forget(&self, _: &str) {
        self.0.secret_accesses.fetch_add(1, Ordering::SeqCst);
    }
}
impl UnusedSecrets {
    fn touched<T>(&self) -> Result<T> {
        self.0.secret_accesses.fetch_add(1, Ordering::SeqCst);
        Err(Error::internal("the admission fixture must not touch a secret store"))
    }
}
const PROBE_RECIPE: &str = "fixture.operational";
const PROBE_RIGHTS: &[culprit_model::error::DeclaredRight] =
    &[culprit_model::error::DeclaredRight::everywhere("pg_read_all_stats")];
struct NoStatements;
#[async_trait::async_trait]
impl SeenStatements for NoStatements {
    async fn known(&self, _: &culprit_protocol::CollectionTarget, _: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        Err(unused())
    }
    async fn keep(&self, _: &culprit_protocol::CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        Err(unused())
    }
}
struct ProviderProbe(Arc<Boundaries>);
#[async_trait::async_trait]
impl TelemetryProvider for ProviderProbe {
    async fn check_lost_read(
        &self,
        _: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        culprit_protocol::lost_read::ReadCheck::unknown(culprit_protocol::lost_read::EndUnknown::Unsupported)
    }
    fn remember_statements(&self, seen: Arc<dyn SeenStatements>) {
        assert_eq!(self.0.sources.load(Ordering::SeqCst), 0, "a source has its store from its start on");
        *self.0.statements.lock().unwrap() = Some(seen);
    }
    fn next_read_when_busy(&self, when_busy: WhenBusy) {
        self.0.when_busy.lock().unwrap().push(when_busy);
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        input.require_ordinary()?;
        self.0.sources.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(SourceProbe(self.0.clone())))
    }
}
#[async_trait::async_trait]
impl crate::ScanSource for ProviderProbe {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(unused())
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(unused())
    }
}

impl ProviderReads for ProviderProbe {}

#[async_trait::async_trait]
impl crate::QuerySession for ProviderProbe {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(unused())
    }
    async fn live(&self) -> Result<LiveState> {
        Err(unused())
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(unused())
    }
}

#[async_trait::async_trait]
impl Provider for ProviderProbe {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
}
struct SourceProbe(Arc<Boundaries>);
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for SourceProbe {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.0.descriptions.fetch_add(1, Ordering::SeqCst);
        if self.0.refused.load(Ordering::SeqCst) {
            let class = culprit_model::error::DatabaseFailure::Permission;
            return Err(Error::database(ErrorCode::PermissionDenied, class, None));
        }
        Err(unused())
    }
    fn query_count(&self) -> u32 {
        self.0.descriptions.load(Ordering::SeqCst)
    }
    async fn read_page(&mut self, _: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        Err(unused())
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        Err(unused())
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.0.closes.fetch_add(1, Ordering::SeqCst);
        if let Some(captures) = self.0.obstruct_manifest_on_close.lock().unwrap().as_ref() {
            let capture = std::fs::read_dir(captures).unwrap().next().unwrap().unwrap().path();
            let manifest = capture.join("manifest.json");
            std::fs::remove_file(&manifest).unwrap();
            std::fs::create_dir(&manifest).unwrap();
        }
        if self.0.unconfirmed_shutdown.load(Ordering::SeqCst) {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        }
    }
}
fn unused() -> Error {
    Error::new(ErrorCode::Unsupported, "unused admission fixture operation")
}
fn probe_recipe() -> culprit_core::telemetry::RecipeDescriptor {
    culprit_core::telemetry::RecipeDescriptor {
        id: PROBE_RECIPE.into(),
        version: 1,
        late_by_seconds: 0,
        purpose: culprit_protocol::RecipePurpose::Baseline,
        selector: culprit_core::telemetry::RecipeSelector::Collection(baseline_request().selection.collection()),
        subjects: vec![culprit_protocol::recipes::RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: culprit_core::telemetry::RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    }
}
fn configured(path: &Path, state: &Arc<Boundaries>) -> Workspace {
    let factories = state.clone();
    let workspace = Workspace::open_empty_in(path, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_authentication_provider(Arc::new(Credentials(state.clone())))
        .unwrap()
        .with_provider(
            engine_ids::POSTGRES,
            ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec, _context| {
                    factories.factories.fetch_add(1, Ordering::SeqCst);
                    factories.constructed.lock().unwrap().push(SavedRoute::from(spec));
                    assert_eq!(spec.token.as_ref().map(Secret::expose_secret), Some("admission-fixture-private-token"));
                    Ok(Box::new(ProviderProbe(factories.clone())))
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                vec![probe_recipe()],
            )
            .unwrap()
            .with_rights(|recipe| {
                assert_eq!(recipe, PROBE_RECIPE);
                PROBE_RIGHTS
            }),
        )
        .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "pilot".into(),
            input: "host=fixture.postgres.database.azure.com port=5432 dbname=orders user=reader".into(),
            engine: Some(engine_ids::POSTGRES),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();
    workspace.with_secrets(Arc::new(UnusedSecrets(state.clone()))).unwrap()
}
fn baseline_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    }
}
fn admitted(workspace: &Workspace) -> FleetSourceAdmission<'static> {
    FleetSourceAdmission {
        start: ReadAdmission::granted(
            CollectionAdmissionWindow::new(Instant::now(), &baseline_request().budget).unwrap(),
        ),
        route_revision: Some(workspace.connections().route_revision("pilot").unwrap()),
        investigation: None,
        profile: None,
        definitions: None,
        statements: None,
        when_busy: Default::default(),
    }
}
fn assert_no_source(state: &Boundaries) {
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert_eq!(state.sources.load(Ordering::SeqCst), 0);
    assert_eq!(state.descriptions.load(Ordering::SeqCst), 0);
    assert_eq!(state.secret_accesses.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn standalone_parent_dependent_selections_stop_before_route_authentication_admission_or_output() {
    let directory = tempfile::tempdir().unwrap();
    let (_outbox, focus, native_calls) = retained_parent(&directory.path().join("retained-original")).await;
    let state = Arc::new(Boundaries::default());
    let workspace = configured(&directory.path().join("workspace"), &state);
    let parent = focus.participant.parent.capture_ref();
    for selection in [
        CollectionSelection::target_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            crate::capture_fixtures::MssqlFact::PageWaitTasksSelection {
                activity: parent.clone(),
                // Standalone collection must refuse even a structurally qualified context before authenticating it.
                original_context: Box::new(
                    crate::capture_fixtures::page_task_holders::page_task_holder_fixture(
                        crate::capture_fixtures::page_task_holders::PageTaskHolderCase::QualifiedBoth,
                    )
                    .activity_source
                    .activity_read_context()
                    .unwrap(),
                ),
                original_requests: AskedRequests {
                    named: vec![ActivityRequestSelector {
                        key: focus.participant.original.key.clone(),
                        statement_identity: focus.participant.statement_identity.clone().unwrap(),
                    }],
                    left_out: 0,
                },
            },
        ),
        CollectionSelection::Diagnostics {
            parent,
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            step_id: digest(b"parent-dependent-step"),
        },
    ] {
        let request = CollectionRequest { selection, ..baseline_request() };
        request.validate().unwrap();
        assert!(request.selection.focus().is_none(), "a capture prerequisite need not have an Activity focus");
        let output = directory.path().join("unadmitted-pilot");
        let error = workspace
            .collect_once(
                &workspace.connections().select("pilot").unwrap(),
                request,
                &output,
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
        assert_no_workspace_work(&workspace, &output);
    }
    assert_eq!(state.authentication.load(Ordering::SeqCst), 0);
    assert_eq!(state.closes.load(Ordering::SeqCst), 0);
    assert_no_source(&state);
    assert_eq!(native_calls.load(Ordering::SeqCst), 2, "standalone collection must not reopen the original source");
}

#[tokio::test]
async fn standalone_raw_page_targets_reach_normal_route_validation_without_a_parent_resolver() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = configured(&directory.path().join("workspace"), &state);
    let request = CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        ..baseline_request()
    };
    request.validate().unwrap();
    let output = directory.path().join("raw-page-output");
    let connections = workspace.connections();
    let selected = connections.select("pilot").unwrap();
    workspace.connections().remove("pilot").unwrap().report_retirement.unwrap();
    let error = workspace.collect_once(&selected, request, &output, &CancellationToken::new()).await.unwrap_err();
    assert_eq!(
        CollectionStop::from_error(&error),
        CollectionStop::SourceChanged,
        "ordinary raw pages still pass the standalone selection policy"
    );
    assert_eq!(state.authentication.load(Ordering::SeqCst), 0);
    assert_no_source(&state);
    assert_no_workspace_work(&workspace, &output);
}

#[test]
fn native_route_revision_reads_only_saved_metadata_with_hostile_authentication_and_ssh() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = configured(directory.path(), &state);
    let id = workspace.connections().id("pilot").unwrap();
    let account = workspace.store.stage_password_account(&id).unwrap();
    workspace
        .store
        .try_update("pilot", |saved| {
            saved.password_account = Some(account);
            Ok(())
        })
        .unwrap();
    for auth in [AuthKind::PASSWORD, AuthKind::ENTRA, AuthKind::AWS_IAM, AuthKind::NONE] {
        workspace
            .store
            .update("pilot", |saved| {
                saved.auth = auth;
                saved.ssh = Some(SshConfig {
                    destination: "invalid ssh destination with spaces".into(),
                    port: Some(0),
                    identity_file: Some("/not-a-readable-private-key".into()),
                });
                saved.options.insert("sslrootcert".into(), "/no-readable-root-certificate".into());
            })
            .unwrap();
        let before = std::fs::read(workspace.paths.connections_file()).unwrap();
        let revision = workspace.connections().route_revision("pilot").unwrap();
        assert!(valid_digest(&revision));
        assert_eq!(workspace.connections().route_revision("pilot").unwrap(), revision);
        assert_eq!(std::fs::read(workspace.paths.connections_file()).unwrap(), before);
    }
    assert_eq!(state.authentication.load(Ordering::SeqCst), 0);
    assert_no_source(&state);
    assert!(!workspace.collection_admission_path().exists());
}

#[tokio::test(start_paused = true)]
async fn a_mutated_saved_route_or_expired_start_fails_before_ssh_authentication_or_provider_construction() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = configured(directory.path(), &state);
    let original = admitted(&workspace);
    workspace
        .store
        .update("pilot", |saved| {
            saved.host = "a-different-host.invalid".into();
            saved.ssh = Some(SshConfig {
                destination: "invalid ssh destination with spaces".into(),
                port: Some(0),
                identity_file: None,
            });
        })
        .unwrap();
    let error = workspace.connections().provider_admitted("pilot", &original).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    let expired = admitted(&workspace);
    tokio::time::advance(culprit_native_collector::collector::capture::SOURCE_ADMISSION_START_WINDOW).await;
    let error = workspace.connections().provider_admitted("pilot", &expired).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::AdmissionExpired);
    assert_eq!(state.authentication.load(Ordering::SeqCst), 0);
    assert_no_source(&state);
    assert!(!workspace.collection_admission_path().exists());
}

#[tokio::test(start_paused = true)]
async fn admitted_authentication_keeps_the_captured_route_and_never_opens_after_a_concurrent_edit() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    state.hold_authentication.store(true, Ordering::SeqCst);
    let workspace = configured(directory.path(), &state);
    let admission = admitted(&workspace);
    let original = workspace.store.get("pilot").unwrap().spec();
    let route = AuthenticationRoute {
        engine: original.engine.clone().unwrap(),
        host: original.host.clone(),
        port: original.port,
        user: original.user.clone(),
        auth: original.auth.clone(),
        region: original.option("region").map(str::to_string),
        tenant: original.option("entra-tenant").map(str::to_string),
        client_id: original.option("entra-client-id").map(str::to_string),
        login: original.option("entra-login").map(str::to_string),
    };
    let connections = workspace.connections();
    let provider = connections.provider_admitted("pilot", &admission);
    tokio::pin!(provider);
    tokio::select! { biased; _ = &mut provider => panic!("authentication must still own its gated future"), _ = state.entered.notified() => {} }
    workspace
        .store
        .update("pilot", |saved| {
            saved.host = "replacement.invalid".into();
            saved.port = Some(6543);
            saved.database = Some("replacement".into());
            saved.user = Some("replacement-user".into());
            saved.auth = AuthKind::NONE;
            saved.environment = Environment::Development;
            saved.options.insert("region".into(), "replacement".into());
            saved.ssh = Some(SshConfig {
                destination: "invalid ssh destination with spaces".into(),
                port: Some(0),
                identity_file: None,
            });
        })
        .unwrap();
    state.release.notify_one();
    let error = provider.await.err().expect("a changed route must not reach the provider");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(*state.requests.lock().unwrap(), vec![route]);
    assert!(state.constructed.lock().unwrap().is_empty());
    assert_ne!(workspace.connections().route_revision("pilot").unwrap(), admission.route_revision.as_deref().unwrap());
    assert_eq!(state.authentication.load(Ordering::SeqCst), 1);
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert_eq!(state.sources.load(Ordering::SeqCst), 0);
    assert_eq!(state.secret_accesses.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn a_read_that_waits_too_long_for_an_earlier_one_says_so_and_opens_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = configured(directory.path(), &state);
    let gate = workspace.source_gate_for("pilot");
    let _earlier = gate.acquire().await.unwrap();
    let (admission, budget) = (admitted(&workspace), baseline_request().budget);
    let connections = workspace.connections();
    let route = connections.saved_route("pilot").unwrap().for_collection();
    let late = connections.observed_provider_admitted_on(&route, &admission, &budget, workspace.roster()).await;
    let error = late.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::AdmissionExpired);
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("source.admission.deadline"), "it names the step");
    assert_no_source(&state);
}

#[tokio::test(start_paused = true)]
async fn authentication_that_outlives_the_reserved_start_never_reaches_the_lazy_provider_factory() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    state.hold_authentication.store(true, Ordering::SeqCst);
    let workspace = configured(directory.path(), &state);
    let admission = admitted(&workspace);
    let connections = workspace.connections();
    let provider = connections.provider_admitted("pilot", &admission);
    tokio::pin!(provider);
    tokio::select! { biased; _ = &mut provider => panic!("authentication must still own its gated future"), _ = state.entered.notified() => {} }
    tokio::time::advance(culprit_native_collector::collector::capture::SOURCE_ADMISSION_START_WINDOW).await;
    let error = provider.await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::AdmissionExpired);
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("source.open.deadline"), "it names the step");
    assert_eq!(state.authentication.load(Ordering::SeqCst), 1);
    assert_eq!(state.authenticated.load(Ordering::SeqCst), 0);
    assert!(!state.active_authentication.load(Ordering::SeqCst));
    state.release.notify_one();
    assert_no_source(&state);
}

#[tokio::test]
async fn bound_collection_rechecks_its_route_before_consuming_credentials() {
    for (edit, fails) in [(true, false), (true, true), (false, true), (false, false)] {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(Boundaries::default());
        state.hold_authentication.store(true, Ordering::SeqCst);
        state.authentication_failure.store(fails, Ordering::SeqCst);
        let workspace = configured(directory.path(), &state);
        let admission = admitted(&workspace);
        let cancellation = CancellationToken::new();
        let mut outbox =
            Outbox::create(crate::capture_fixture_roster(), &directory.path().join("outbox"), Default::default())
                .unwrap();
        let connections = workspace.connections();
        let pilot = connections.select("pilot").unwrap();
        let collection =
            workspace.collect_into_outbox_admitted(&pilot, baseline_request(), &mut outbox, &cancellation, &admission);
        let mut collection = Box::pin(tokio::time::timeout(Duration::from_secs(60), collection));
        tokio::select! {
            _ = state.entered.notified() => {}
            _ = &mut collection => panic!("the authenticated source did not wait for credentials"),
        }
        if edit {
            workspace.store.update("pilot", |row| row.no_query_log = !row.no_query_log).unwrap();
        }
        state.release.notify_one();
        let outcome = collection.await.expect("admitted collection did not settle");
        assert_eq!(state.factories.load(Ordering::SeqCst), u32::from(!edit && !fails));
        if edit {
            assert_eq!(CollectionStop::from_error(&outcome.result.unwrap_err()), CollectionStop::SourceChanged);
        } else if fails {
            assert_eq!(outcome.result.unwrap_err().message, "fixture authentication rejected");
        } else {
            assert_eq!(outcome.result.unwrap_err().message, unused().message);
            assert_eq!(state.descriptions.load(Ordering::SeqCst), 1);
            assert_eq!(state.closes.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn capture_controller_cancels_late_authentication_without_telemetry_or_native_debt() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    state.hold_authentication.store(true, Ordering::SeqCst);
    let workspace = configured(directory.path(), &state);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &directory.path().join("outbox"), OutboxLimits::default())
            .unwrap();
    outbox.recover().await.unwrap();
    let admission = admitted(&workspace);
    let request = baseline_request();
    let cancellation = CancellationToken::new();
    let connections = workspace.connections();
    let pilot = connections.select("pilot").unwrap();
    let late = {
        let capture = workspace.collect_into_outbox_admitted(&pilot, request, &mut outbox, &cancellation, &admission);
        tokio::pin!(capture);
        tokio::select! { biased; _ = &mut capture => panic!("capture must reach the controlled authentication boundary"), _ = state.entered.notified() => {} }
        // Filesystem setup has completed. Pause only now, so real blocking I/O cannot advance this test's clock to the start deadline.
        tokio::time::pause();
        tokio::time::advance(
            culprit_native_collector::collector::capture::SOURCE_ADMISSION_START_WINDOW + Duration::from_millis(1),
        )
        .await;
        capture.await
    };
    assert_eq!((late.source_work, late.attempt), (SourceWorkState::NotStarted, None));
    let error = late.result.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::AdmissionExpired);
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("capture.open.deadline"));
    assert_eq!(state.authenticated.load(Ordering::SeqCst), 0);
    assert!(!state.active_authentication.load(Ordering::SeqCst));
    assert_no_source(&state);
    assert!(!format!("{error:?}").contains("admission-fixture-private-token"));
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
    let expired = workspace
        .collect_into_outbox_admitted(&pilot, baseline_request(), &mut outbox, &CancellationToken::new(), &admission)
        .await;
    assert_eq!(expired.source_work, SourceWorkState::NotStarted);
    assert!(expired.attempt.is_none(), "an expired dispatch must not invent an allocated attempt");
    assert_eq!(CollectionStop::from_error(&expired.result.unwrap_err()), CollectionStop::AdmissionExpired);
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.charged_bytes), (0, 0), "nothing was sent, so nothing is kept");
    assert_eq!((status.source_debts, status.unconfirmed_sources, status.connection_controls_pending), (0, 0, 0));
}

#[tokio::test]
async fn an_unchanged_admitted_route_can_reach_the_source_and_settle_its_confirmed_close() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = configured(directory.path(), &state);
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &directory.path().join("outbox"), OutboxLimits::default())
            .unwrap();
    outbox.recover().await.unwrap();
    let store: Arc<dyn SeenStatements> = Arc::new(NoStatements);
    let when_busy = WhenBusy::GoesAnyway;
    let admission = FleetSourceAdmission { statements: Some(store.clone()), when_busy, ..admitted(&workspace) };
    let outcome = workspace
        .collect_into_outbox_admitted(
            &workspace.connections().select("pilot").unwrap(),
            baseline_request(),
            &mut outbox,
            &CancellationToken::new(),
            &admission,
        )
        .await;
    assert_eq!(outcome.source_work, SourceWorkState::Quiescent);
    let receipt = outcome.attempt.unwrap();
    assert!(receipt.is_valid());
    assert!(receipt.manifest_sha256.is_some(), "describe failed after the initial manifest was durably written");
    assert_eq!(outbox.attempt_receipt(&receipt.capture, None).await.unwrap(), receipt);
    let error = outcome.result.unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported, "the fixture's native describe boundary must actually run");
    assert_eq!(state.authentication.load(Ordering::SeqCst), 1);
    assert_eq!(state.authenticated.load(Ordering::SeqCst), 1);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert_eq!(state.sources.load(Ordering::SeqCst), 1);
    assert_eq!(state.descriptions.load(Ordering::SeqCst), 1);
    assert!(state.statements.lock().unwrap().as_ref().is_some_and(|given| Arc::ptr_eq(given, &store)));
    assert_eq!(*state.when_busy.lock().unwrap(), [when_busy]);
    assert_eq!(state.closes.load(Ordering::SeqCst), 1);
    assert_eq!(state.secret_accesses.load(Ordering::SeqCst), 0);
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn a_read_that_the_server_refuses_names_the_right_that_the_provider_declares_for_it() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    state.refused.store(true, Ordering::SeqCst);
    let workspace = configured(directory.path(), &state);
    let output = directory.path().join("refused");
    let error = workspace
        .collect_once(
            &workspace.connections().select("pilot").unwrap(),
            baseline_request(),
            &output,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(state.descriptions.load(Ordering::SeqCst), 1);
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(
        error.diagnostic().unwrap().refusal,
        Some(culprit_model::error::SourceRefusal::missing_right(PROBE_RIGHTS))
    );
}

#[tokio::test]
async fn rejected_authentication_retains_allocated_manifest_before_native_description() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    state.authentication_failure.store(true, Ordering::SeqCst);
    let workspace = configured(directory.path(), &state);
    let path = directory.path().join("outbox");
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, OutboxLimits::default()).unwrap();
    let outcome = workspace
        .collect_into_outbox_admitted(
            &workspace.connections().select("pilot").unwrap(),
            baseline_request(),
            &mut outbox,
            &CancellationToken::new(),
            &admitted(&workspace),
        )
        .await;
    assert_eq!(outcome.source_work, SourceWorkState::NotStarted);
    assert_eq!(outcome.result.unwrap_err().code, ErrorCode::PermissionDenied);
    let receipt = outcome.attempt.unwrap();
    assert!(receipt.is_valid());
    let bytes =
        std::fs::read(path.join("captures").join(&receipt.capture.observation_id).join("manifest.json")).unwrap();
    assert_eq!(receipt.manifest_sha256, Some(digest(&bytes).into()));
    let manifest: CollectionManifest = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(manifest.capture, receipt.capture);
    assert!(manifest.description.is_none());
    assert!(matches!(manifest.status, CollectionStatus::Incomplete(_)));
    assert_eq!(manifest.source_queries, 0);
    assert_eq!(state.authentication.load(Ordering::SeqCst), 1);
    assert_no_source(&state);
    assert!(!workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn invalid_manifest_receipt_cannot_erase_allocated_identity_or_unconfirmed_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    state.unconfirmed_shutdown.store(true, Ordering::SeqCst);
    let path = directory.path().join("outbox");
    *state.obstruct_manifest_on_close.lock().unwrap() = Some(path.join("captures"));
    let workspace = configured(directory.path(), &state);
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, OutboxLimits::default()).unwrap();
    let outcome = workspace
        .collect_into_outbox_admitted(
            &workspace.connections().select("pilot").unwrap(),
            baseline_request(),
            &mut outbox,
            &CancellationToken::new(),
            &admitted(&workspace),
        )
        .await;
    assert_eq!(outcome.source_work, SourceWorkState::Unconfirmed);
    let receipt = outcome.attempt.unwrap();
    assert!(receipt.is_valid());
    assert!(receipt.manifest_sha256.is_none(), "an invalid existing artifact cannot acquire an attested digest");
    assert_eq!(outcome.result.unwrap_err().detail, Some(ErrorDetail::Outbox(OutboxProblem::Integrity)));
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.source_debts, status.ready), (1, 1, 0));
    assert_eq!(status.entries[0].capture, receipt.capture);
    assert_eq!(status.entries[0].source_work, SourceWorkState::Unconfirmed);
    assert!(workspace.collection_admission_status().await.unwrap().source_quiescence_required);
}

#[tokio::test(start_paused = true)]
async fn interval_discovery_refuses_tls_hardening_before_authentication() {
    use crate::{ConnectionSettings, connection::route_change_test};
    use culprit_protocol::ConnectionSecurity;

    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = std::rc::Rc::new(configured(directory.path(), &state));
    workspace
        .store
        .update("pilot", |row| {
            row.options.insert("sslmode".into(), "verify-ca".into());
        })
        .unwrap();
    let admission = admitted(&workspace);
    let writer = workspace.clone();
    route_change_test::change_once(move || {
        writer
            .connections()
            .set_settings(
                "pilot",
                &ConnectionSettings {
                    environment: Environment::Development,
                    security: Some(ConnectionSecurity { mode: Some("verify-full".into()), ..Default::default() }),
                },
            )
            .unwrap();
    });

    let request = IntervalDiscoveryRequest {
        from: "2026-01-02T00:00:00Z".into(),
        until: "2026-01-02T01:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    };
    let result = workspace
        .discover_intervals_admitted(&workspace.connections().select("pilot").unwrap(), &request, &admission)
        .await;
    assert_eq!(workspace.store.get("pilot").unwrap().options["sslmode"], "verify-full");
    let requests = state.requests.lock().unwrap();
    assert!(requests.is_empty(), "authentication received an endpoint after its TLS policy changed");
    let failure = result.unwrap_err();
    assert_eq!(failure.error.code, ErrorCode::QueryFailed);
    assert_eq!(CollectionStop::from_error(&failure.error), CollectionStop::SourceChanged);
    assert_no_source(&state);
}

#[tokio::test(start_paused = true)]
async fn stale_fleet_revision_preserves_a_concurrent_deletion_error() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(Boundaries::default());
    let workspace = std::rc::Rc::new(configured(directory.path(), &state));
    let admission = admitted(&workspace);
    workspace
        .store
        .update("pilot", |row| {
            row.options.insert("sslmode".into(), "verify-full".into());
        })
        .unwrap();
    let connections = workspace.connections();

    let Err(present) = connections.provider_admitted("pilot", &admission).await else {
        panic!("admitted an existing route with a stale fleet revision");
    };
    assert_eq!(present.code, ErrorCode::QueryFailed);
    assert_eq!(present.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::SourceChanged)));

    let writer = workspace.clone();
    crate::connection::route_change_test::change_once(move || {
        writer.store.remove("pilot").unwrap();
    });
    let Err(deleted) = connections.provider_admitted("pilot", &admission).await else {
        panic!("admitted a deleted route");
    };
    assert_eq!(deleted.code, ErrorCode::NotFound, "fresh lookup error must precede the stale fleet revision");
    assert_eq!(deleted.detail, Some(ErrorDetail::ConnectionNotFound));
    let expected = crate::store::connection_not_found("pilot");
    assert_eq!(deleted.message, expected.message);
    assert_eq!(deleted.hint, expected.hint);
    assert_eq!(state.authentication.load(Ordering::SeqCst), 0);
    assert_no_source(&state);
}
