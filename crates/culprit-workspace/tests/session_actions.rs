//! Exact native targets cross the Workspace action boundary; all native work here is a bounded scripted provider.
mod session_authority;
pub(crate) mod support;

use culprit_portable_roster::engine_ids;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use async_trait::async_trait;
use culprit_core::LiveState;
use culprit_model::{
    AuthKind, Environment, ServerInfo, SessionAction,
    error::{Error, ErrorCode, ErrorDetail, Result},
    error_detail::CollectionStop,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SessionActionRequest;
use culprit_protocol::{SessionActionOutcome, SessionActionTarget, SourceShutdown, connection::ConnectionSpec};
use culprit_workspace::{NewConnection, Provider, ProviderReads, ProviderRegistration, Workspace};

struct State {
    current: Mutex<SessionActionTarget>,
    live_override: Mutex<Option<LiveState>>,
    received: Mutex<Vec<(SessionActionTarget, SessionAction)>>,
    signals: AtomicUsize,
    factories: AtomicUsize,
    factory_routes: Mutex<Vec<(String, Environment)>>,
    supported: AtomicBool,
    own_actor: AtomicBool,
    fail_before_signal: AtomicBool,
    uncertain_after_signal: AtomicBool,
    uncertain: AtomicBool,
    hold_action: AtomicBool,
    action_entered: tokio::sync::Notify,
}
impl Default for State {
    fn default() -> Self {
        Self {
            current: Mutex::new(support::target(engine_ids::POSTGRES, "42")),
            live_override: Mutex::new(None),
            received: Mutex::new(vec![]),
            signals: AtomicUsize::new(0),
            factories: AtomicUsize::new(0),
            factory_routes: Mutex::new(vec![]),
            supported: AtomicBool::new(true),
            own_actor: AtomicBool::new(false),
            fail_before_signal: AtomicBool::new(false),
            uncertain_after_signal: AtomicBool::new(false),
            uncertain: AtomicBool::new(false),
            hold_action: AtomicBool::new(false),
            action_entered: tokio::sync::Notify::new(),
        }
    }
}

struct NativeAction(Arc<State>);
#[async_trait]
impl culprit_workspace::ScanSource for NativeAction {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        if self.0.uncertain.load(Ordering::Acquire) { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(unused())
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(unused())
    }
}

impl ProviderReads for NativeAction {}

#[async_trait]
impl culprit_workspace::QuerySession for NativeAction {
    async fn live(&self) -> Result<LiveState> {
        if let Some(live) = &*self.0.live_override.lock().unwrap() {
            return Ok(live.clone());
        }
        let mut live = support::live(engine_ids::POSTGRES, "42");
        live.sessions[0].action_target = Some(self.0.current.lock().unwrap().clone());
        live.session_actions = self.session_actions();
        Ok(live)
    }
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(unused())
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(unused())
    }
}

#[async_trait]
impl Provider for NativeAction {
    fn session_actions(&self) -> Vec<SessionAction> {
        if self.0.supported.load(Ordering::Acquire) {
            vec![SessionAction::Cancel, SessionAction::Terminate]
        } else {
            vec![]
        }
    }
    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.received.lock().unwrap().push((target.clone(), action));
        self.0.action_entered.notify_one();
        if self.0.hold_action.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        target.require_current(&self.0.current.lock().unwrap(), action)?;
        if self.0.own_actor.load(Ordering::Acquire) {
            return Err(Error::invalid("fixture refuses its own native actor"));
        }
        if self.0.fail_before_signal.load(Ordering::Acquire) {
            return Err(SessionActionTarget::signal_failed());
        }
        self.0.signals.fetch_add(1, Ordering::SeqCst);
        self.0.uncertain.store(self.0.uncertain_after_signal.load(Ordering::Acquire), Ordering::Release);
        // This is a recorded dispatch after precheck, never an atomic native generation-CAS claim.
        Ok(SessionActionOutcome::SignalSent)
    }
}
fn unused() -> Error {
    Error::new(ErrorCode::Unsupported, "unused fixture operation")
}

fn workspace(path: &std::path::Path, state: &Arc<State>) -> Workspace {
    let state = state.clone();
    Workspace::open_in(path, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec: &ConnectionSpec, _context| {
                    state.factories.fetch_add(1, Ordering::SeqCst);
                    state.factory_routes.lock().unwrap().push((spec.host.clone(), spec.environment));
                    Ok(Box::new(NativeAction(state.clone())))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap()
}
fn add(workspace: &Workspace, environment: Environment, auth: AuthKind) {
    workspace
        .connections()
        .add(NewConnection {
            name: "pilot".into(),
            input: if auth == AuthKind::ENTRA {
                "postgres://reader@fixture.postgres.database.azure.com:5432/shop"
            } else {
                "postgres://reader@action.fixture.invalid:5432/shop"
            }
            .into(),
            environment,
            auth: Some(auth),
            ..Default::default()
        })
        .unwrap();
}
async fn request(workspace: &Workspace, action: SessionAction) -> SessionActionRequest {
    workspace
        .execution()
        .live(&workspace.connections().select("pilot").unwrap())
        .await
        .unwrap()
        .view()
        .action_request_in("42", action, crate::fixture_admission::fixture_roster())
        .unwrap()
}
async fn debt(workspace: &Workspace) -> culprit_protocol::CollectionAdmissionStatus {
    workspace.collection_admission_status().await.unwrap()
}

#[derive(Default)]
struct Credentials {
    calls: AtomicUsize,
    hold: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
#[async_trait]
impl culprit_auth::DatabaseTokenProvider for Credentials {
    fn auth_kind(&self) -> AuthKind {
        AuthKind::ENTRA
    }
    async fn database_token(
        &self,
        _: culprit_auth::DatabaseTokenRequest<'_>,
    ) -> Result<culprit_auth::DatabaseCredential> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.hold.load(Ordering::Acquire) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        Ok(culprit_auth::DatabaseCredential { token: "synthetic-test-credential".into(), username: None })
    }
}

#[tokio::test]
async fn a_frozen_live_target_reaches_one_provider_attempt_and_reports_only_signal_sent() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = workspace(directory.path(), &state);
    add(&workspace, Environment::Development, AuthKind::NONE);
    let request = request(&workspace, SessionAction::Cancel).await;
    assert_eq!(
        workspace
            .execution()
            .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
            .await
            .unwrap(),
        SessionActionOutcome::SignalSent
    );
    assert_eq!(*state.received.lock().unwrap(), vec![(request.target, SessionAction::Cancel)]);
    assert_eq!(state.signals.load(Ordering::SeqCst), 1);
    assert_eq!(
        *state.factory_routes.lock().unwrap(),
        vec![("action.fixture.invalid".into(), Environment::Development); 2]
    );
    assert!(!debt(&workspace).await.source_quiescence_required);
}

#[tokio::test]
async fn invalid_or_unbound_requests_do_not_construct_a_provider_or_start_source_ownership() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = workspace(directory.path(), &state);
    add(&workspace, Environment::Development, AuthKind::NONE);
    let mut invalid = support::unbound_request("pilot", SessionAction::Cancel);
    invalid.target.activity.request = None;
    let connections = workspace.connections();
    let pilot = connections.select("pilot").unwrap();
    assert_eq!(
        workspace.execution().interrupt_session(&pilot, &invalid).await.unwrap_err().code,
        ErrorCode::Unsupported
    );
    let changed = workspace
        .execution()
        .interrupt_session(&pilot, &support::unbound_request("pilot", SessionAction::Terminate))
        .await
        .unwrap_err();
    assert_eq!(changed.detail, Some(ErrorDetail::SessionActionChanged));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(state.received.lock().unwrap().is_empty());
    assert!(!workspace.paths().data.join("source-admission").exists());
}

#[tokio::test]
async fn production_refuses_before_target_validation_or_any_factory_work() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = workspace(directory.path(), &state);
    add(&workspace, Environment::Production, AuthKind::NONE);
    let mut request = support::unbound_request("pilot", SessionAction::Cancel);
    request.route.revision.clear();
    request.target.activity.session.generation.clear();
    let error = workspace
        .execution()
        .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert!(error.message.contains("pilot"));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(!workspace.paths().data.join("source-admission").exists());
}

#[tokio::test]
async fn a_saved_route_change_refuses_before_credentials_factory_or_new_admission() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let credentials = Arc::new(Credentials::default());
    let workspace = workspace(directory.path(), &state).with_database_tokens(credentials.clone()).unwrap();
    add(&workspace, Environment::Development, AuthKind::ENTRA);
    let request = request(&workspace, SessionAction::Cancel).await;
    let factories = state.factories.load(Ordering::SeqCst);
    let authenticated = credentials.calls.load(Ordering::SeqCst);
    let admission = debt(&workspace).await;
    workspace.connections().set_environment("pilot", Environment::Local).unwrap();
    let error = workspace
        .execution()
        .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::SessionActionChanged));
    assert_eq!(credentials.calls.load(Ordering::SeqCst), authenticated);
    assert_eq!(state.factories.load(Ordering::SeqCst), factories);
    assert!(state.received.lock().unwrap().is_empty());
    assert_eq!(debt(&workspace).await, admission);
}

#[tokio::test]
async fn a_route_replaced_during_credential_acquisition_cannot_reach_a_provider_factory_or_signal() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let credentials = Arc::new(Credentials::default());
    let workspace = Arc::new(workspace(directory.path(), &state).with_database_tokens(credentials.clone()).unwrap());
    add(&workspace, Environment::Development, AuthKind::ENTRA);
    let request = request(&workspace, SessionAction::Cancel).await;
    let factories = state.factories.load(Ordering::SeqCst);
    credentials.hold.store(true, Ordering::Release);
    let running = workspace.clone();
    let task = tokio::spawn(async move {
        let connections = running.connections();
        let pilot = connections.select("pilot").unwrap();
        running.execution().interrupt_session(&pilot, &request).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), credentials.entered.notified()).await.unwrap();
    workspace.connections().set_environment("pilot", Environment::Local).unwrap();
    credentials.release.notify_one();
    let error = task.await.unwrap().unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::SessionActionChanged));
    assert_eq!(state.factories.load(Ordering::SeqCst), factories);
    assert!(state.received.lock().unwrap().is_empty());
    assert_eq!(state.signals.load(Ordering::SeqCst), 0);
    assert!(!debt(&workspace).await.source_quiescence_required);
}

#[tokio::test]
async fn changed_native_source_session_request_or_statement_cannot_be_replaced_by_a_fresh_target() {
    for field in 0..6 {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let workspace = workspace(directory.path(), &state);
        add(&workspace, Environment::Development, AuthKind::NONE);
        let request = request(&workspace, SessionAction::Cancel).await;
        {
            let mut current = state.current.lock().unwrap();
            match field {
                0 => current.activity.session.generation = "replacement-session".into(),
                1 => current.activity.request.as_mut().unwrap().generation = "replacement-request".into(),
                2 => current.statement.as_mut().unwrap().id = "replacement-statement".into(),
                3 => current.context.database_writable = Some(false),
                4 => {
                    current.context.partition =
                        culprit_protocol::SourcePartition::InstanceLocal { member: None, epoch: None }
                }
                _ => {
                    current.context.target =
                        culprit_protocol::CollectionTarget::Database(culprit_model::identity::DatabaseIdentity::server(
                            engine_ids::POSTGRES,
                            "other",
                            "other.fixture.invalid",
                            5432,
                            Some("other-generation".into()),
                        ))
                }
            }
        }
        let error = workspace
            .execution()
            .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::SessionActionChanged), "field {field}");
        assert_eq!(*state.received.lock().unwrap(), vec![(request.target, SessionAction::Cancel)]);
        assert_eq!(state.signals.load(Ordering::SeqCst), 0);
        assert!(!debt(&workspace).await.source_quiescence_required);
    }
}

#[tokio::test]
async fn whole_session_termination_does_not_cancel_the_replacement_request_by_substitution() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = workspace(directory.path(), &state);
    add(&workspace, Environment::Development, AuthKind::NONE);
    let request = request(&workspace, SessionAction::Terminate).await;
    state.current.lock().unwrap().activity.request.as_mut().unwrap().generation = "next-native-request".into();
    assert_eq!(
        workspace
            .execution()
            .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
            .await
            .unwrap(),
        SessionActionOutcome::SignalSent
    );
    assert_eq!(*state.received.lock().unwrap(), vec![(request.target, SessionAction::Terminate)]);
    assert_eq!(state.signals.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unsupported_and_self_targets_send_no_signal_and_settle_their_owned_source() {
    for own in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(State::default());
        let workspace = workspace(directory.path(), &state);
        add(&workspace, Environment::Development, AuthKind::NONE);
        let request = request(&workspace, SessionAction::Cancel).await;
        state.supported.store(own, Ordering::Release);
        state.own_actor.store(own, Ordering::Release);
        let error = workspace
            .execution()
            .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
            .await
            .unwrap_err();
        assert_eq!(error.code, if own { ErrorCode::InvalidInput } else { ErrorCode::Unsupported });
        assert_eq!(state.received.lock().unwrap().len(), usize::from(own));
        assert_eq!(state.signals.load(Ordering::SeqCst), 0);
        assert!(!debt(&workspace).await.source_quiescence_required);
    }
}

#[tokio::test]
async fn a_quiet_failed_attempt_can_be_followed_by_a_new_explicit_action_without_automatic_retry() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = workspace(directory.path(), &state);
    add(&workspace, Environment::Development, AuthKind::NONE);
    let request = request(&workspace, SessionAction::Cancel).await;
    state.fail_before_signal.store(true, Ordering::Release);
    let connections = workspace.connections();
    let pilot = connections.select("pilot").unwrap();
    assert_eq!(
        workspace.execution().interrupt_session(&pilot, &request).await.unwrap_err().code,
        ErrorCode::QueryFailed
    );
    assert_eq!(state.received.lock().unwrap().len(), 1);
    assert_eq!(state.signals.load(Ordering::SeqCst), 0);
    assert!(!debt(&workspace).await.source_quiescence_required);
    state.fail_before_signal.store(false, Ordering::Release);
    assert_eq!(
        workspace.execution().interrupt_session(&pilot, &request).await.unwrap(),
        SessionActionOutcome::SignalSent
    );
    assert_eq!(state.received.lock().unwrap().len(), 2);
    assert_eq!(state.signals.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unconfirmed_shutdown_cannot_return_success_retry_or_release_native_debt_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let first = workspace(directory.path(), &state);
    add(&first, Environment::Development, AuthKind::NONE);
    let request = request(&first, SessionAction::Cancel).await;
    state.uncertain_after_signal.store(true, Ordering::Release);
    let first_connections = first.connections();
    let first_pilot = first_connections.select("pilot").unwrap();
    let error = first.execution().interrupt_session(&first_pilot, &request).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(state.signals.load(Ordering::SeqCst), 1);
    assert!(debt(&first).await.source_quiescence_required);
    let factories = state.factories.load(Ordering::SeqCst);
    assert!(first.execution().interrupt_session(&first_pilot, &request).await.is_err());
    drop(first_pilot);
    drop(first);
    let restarted = workspace(directory.path(), &state);
    assert!(
        restarted
            .execution()
            .interrupt_session(&restarted.connections().select("pilot").unwrap(), &request)
            .await
            .is_err()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), factories);
    assert_eq!(state.received.lock().unwrap().len(), 1);
    assert!(debt(&restarted).await.source_quiescence_required);
}

#[tokio::test]
async fn dropping_an_action_future_retains_ownership_and_cannot_start_a_replacement_provider() {
    let directory = tempfile::tempdir().unwrap();
    let state = Arc::new(State::default());
    let workspace = Arc::new(workspace(directory.path(), &state));
    add(&workspace, Environment::Development, AuthKind::NONE);
    let request = request(&workspace, SessionAction::Cancel).await;
    state.hold_action.store(true, Ordering::Release);
    let active = workspace.clone();
    let pending = request.clone();
    let task = tokio::spawn(async move {
        let connections = active.connections();
        let pilot = connections.select("pilot").unwrap();
        active.execution().interrupt_session(&pilot, &pending).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), state.action_entered.notified()).await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(debt(&workspace).await.source_quiescence_required);
    let factories = state.factories.load(Ordering::SeqCst);
    assert!(
        workspace
            .execution()
            .interrupt_session(&workspace.connections().select("pilot").unwrap(), &request)
            .await
            .is_err()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), factories);
    assert_eq!(state.signals.load(Ordering::SeqCst), 0);
    drop(workspace);
    let restarted = self::workspace(directory.path(), &state);
    assert!(
        restarted
            .execution()
            .interrupt_session(&restarted.connections().select("pilot").unwrap(), &request)
            .await
            .is_err()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), factories);
    assert!(debt(&restarted).await.source_quiescence_required);
}

mod request_validation_tests {
    use culprit_model::{
        ActivityKey, NativeActivityIdentity, SessionAction,
        identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    };
    use culprit_protocol::{
        NativeReadContext, SessionActionOutcome, SessionActionRequest, SessionActionRoute, SessionActionTarget,
        SourcePartition,
    };

    fn target() -> SessionActionTarget {
        SessionActionTarget {
            context: NativeReadContext {
                target: DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::POSTGRES,
                    "orders",
                    "fixture.invalid",
                    5432,
                    None,
                )
                .into(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(SharedResourceIdentity {
                        engine: culprit_portable_roster::engine_ids::POSTGRES,
                        kind: SharedResourceKind::Instance,
                        namespace: NativeIdentity::new("native-cluster"),
                        native: NativeIdentity::new("native-member"),
                    }),
                    epoch: Some("native-process-epoch".into()),
                },
                observed_from: "2026-11-15T12:00:00Z".into(),
                observed_until: "2026-11-15T12:00:01Z".into(),
                database_writable: Some(true),
            },
            activity: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "backend-start-1".into() },
                request: Some(NativeActivityIdentity { id: "42".into(), generation: "query-start-1".into() }),
                transaction: None,
            },
            statement: Some(NativeIdentity::new("native-statement-1")),
        }
    }

    #[test]
    fn scoped_session_action_checks_structure_before_the_claimed_engine_syntax() {
        let roster = culprit_portable_roster::builtin_roster();
        use culprit_model::{
            NativeActivityIdentity,
            identity::{SharedResourceIdentity, SharedResourceKind},
        };
        use culprit_protocol::SourcePartition;

        let engine = culprit_portable_roster::engine_ids::POSTGRES;
        let admitted = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let mut request = SessionActionRequest {
            route: SessionActionRoute { connection: "staging".into(), revision: culprit_model::plan::digest(b"route") },
            target: SessionActionTarget {
                context: NativeReadContext {
                    target: culprit_model::identity::DatabaseIdentity::server(
                        engine.clone(),
                        "orders",
                        "fixture.invalid",
                        5432,
                        None,
                    )
                    .into(),
                    partition: SourcePartition::InstanceLocal {
                        member: Some(SharedResourceIdentity {
                            engine: engine.clone(),
                            kind: SharedResourceKind::Instance,
                            namespace: NativeIdentity::new("cluster"),
                            native: NativeIdentity::new("member"),
                        }),
                        epoch: Some("epoch".into()),
                    },
                    observed_from: "2026-11-15T12:00:00Z".into(),
                    observed_until: "2026-11-15T12:00:01Z".into(),
                    database_writable: Some(true),
                },
                activity: ActivityKey {
                    session: NativeActivityIdentity { id: "42".into(), generation: "backend-start".into() },
                    request: None,
                    transaction: None,
                },
                statement: None,
            },
            action: SessionAction::Terminate,
        };
        request.validate_in(&roster).unwrap();
        request.validate_in(&admitted).unwrap();
        let encode = |error: culprit_model::error::Error| serde_json::to_value(error).unwrap();
        let absent = encode(excluded.require(&engine).unwrap_err());
        request.target.activity.session.id = "invalid-pid".into();
        let invalid_syntax = serde_json::json!({
            "code": "invalid_input", "message": "'invalid-pid' is not a session id", "hint": null,
        });
        assert_eq!(encode(request.validate_in(&roster).unwrap_err()), invalid_syntax);
        assert_eq!(encode(request.validate_in(&admitted).unwrap_err()), invalid_syntax);
        assert_eq!(encode(request.validate_in(&excluded).unwrap_err()), absent);
        request.route.connection.clear();
        assert_eq!(encode(request.validate_in(&excluded).unwrap_err()), encode(SessionActionTarget::unavailable()),);
    }

    #[test]
    fn request_requires_an_original_named_route_and_signal_result_does_not_claim_completion() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut request = SessionActionRequest {
            route: SessionActionRoute {
                connection: "staging".into(),
                revision: culprit_model::plan::digest(b"saved-route"),
            },
            target: target(),
            action: SessionAction::Cancel,
        };
        request.validate_in(&roster).unwrap();
        request.route.revision = "a-connection-name-is-not-a-route-revision".into();
        assert!(request.validate_in(&roster).is_err());
        request.route.revision = culprit_model::plan::digest(b"saved-route");
        request.route.connection.clear();
        assert!(request.validate_in(&roster).is_err());
        assert_eq!(serde_json::to_string(&SessionActionOutcome::SignalSent).unwrap(), "\"signal-sent\"");
    }
}
