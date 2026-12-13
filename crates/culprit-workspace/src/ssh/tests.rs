use super::*;
use culprit_model::Secret;
use culprit_model::{
    EngineId,
    error::{Error, ErrorCode, Result},
    t,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::{ConnectionEndpoint, ConnectionSpec, SshConfig};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "culprit-ssh-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ssh(destination: &str) -> SshConfig {
    SshConfig { destination: destination.into(), port: None, identity_file: None }
}
fn spec() -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "shop.internal.example".into(),
        ssh: Some(ssh("prod-bastion")),
        ..Default::default()
    }
}

fn fixture(mode: &'static str, marker: Option<PathBuf>) -> Factory {
    let calls = AtomicUsize::new(0);
    Arc::new(move |_, _| {
        // A libtest child prints a banner on stdout; simulate setup rejection before protocol bytes instead.
        if mode == "hostkey" && calls.fetch_add(1, Ordering::SeqCst) > 0 {
            return Err(command::failure(b"Host key verification failed. private-proxy-diagnostic"));
        }
        let mut command = crate::process::test_process_command("ssh::tests::child_fixture");
        command.env("CULPRIT_SSH_TEST_CHILD", mode);
        if let Some(marker) = &marker {
            command.env("CULPRIT_SSH_TEST_MARKER", marker);
        }
        Ok(command)
    })
}
fn manager(mode: &'static str, marker: Option<PathBuf>) -> Manager {
    Manager { factory: fixture(mode, marker), ..Manager::default() }
}

fn normalize_fixture(ssh: SshConfig, id: EngineId) -> Result<SshConfig> {
    normalize_in(ssh, crate::fixture_admission::fixture_engine(id).spec())
}

fn attach_fixture(manager: &Manager, spec: &mut ConnectionSpec) -> Result<()> {
    let owner = spec.engine.as_ref().map(crate::fixture_admission::fixture_engine);
    manager.attach_in(spec, owner)
}

#[derive(Default)]
struct ListingCredentials(AtomicUsize);
impl ListingCredentials {
    fn touched(&self) -> Error {
        self.0.fetch_add(1, Ordering::SeqCst);
        Error::internal("metadata listing must not acquire credentials")
    }
}
impl culprit_auth::SecretStore for ListingCredentials {
    fn get(&self, _: &str) -> Result<Option<Secret>> {
        Err(self.touched())
    }
    fn set(&self, _: &str, _: &Secret) -> Result<()> {
        Err(self.touched())
    }
    fn delete(&self, _: &str) -> Result<()> {
        Err(self.touched())
    }
    fn forget(&self, _: &str) {
        let _ = self.touched();
    }
}
#[async_trait::async_trait]
impl culprit_auth::DatabaseTokenProvider for ListingCredentials {
    fn auth_kind(&self) -> culprit_model::AuthKind {
        culprit_model::AuthKind::ENTRA
    }
    async fn database_token(
        &self,
        _: culprit_auth::DatabaseTokenRequest<'_>,
    ) -> Result<culprit_auth::DatabaseCredential> {
        Err(self.touched())
    }
}
#[async_trait::async_trait]
impl culprit_auth::DatabaseAuthentication for ListingCredentials {
    fn auth_kind(&self) -> culprit_model::AuthKind {
        culprit_model::AuthKind::ENTRA
    }
    async fn credential(
        &self,
        _: culprit_auth::AuthenticationInput<'_>,
        _: &dyn culprit_auth::SecretStore,
    ) -> Result<culprit_auth::DatabaseCredential> {
        Err(self.touched())
    }
}

#[test]
fn static_recipe_listing_never_touches_saved_secrets_tokens_ssh_or_the_provider_factory() {
    use culprit_model::AuthKind;
    let directory = tempfile::tempdir().unwrap();
    let factories = Arc::new(AtomicUsize::new(0));
    let factory_calls = factories.clone();
    let registration = crate::ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(move |_, _context| {
            factory_calls.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("listing must not construct the provider"))
        }),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let workspace = crate::Workspace::open_empty_in(
        directory.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .with_provider(engine_ids::POSTGRES, registration)
    .unwrap();
    workspace
        .connections()
        .add(crate::NewConnection {
            name: "catalog".into(),
            input: "postgres://reader@fixture.internal/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let credentials = Arc::new(ListingCredentials::default());
    let mut workspace = workspace
        .with_secrets(credentials.clone())
        .unwrap()
        .with_authentication_provider(credentials.clone())
        .unwrap()
        .with_database_tokens(credentials.clone())
        .unwrap();
    let ssh_calls = Arc::new(AtomicUsize::new(0));
    let ssh_observed = ssh_calls.clone();
    workspace.ssh = Manager {
        factory: Arc::new(move |_, _| {
            ssh_observed.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("listing must not construct SSH commands"))
        }),
        ..Manager::default()
    };
    for auth in [AuthKind::NONE, AuthKind::PASSWORD, AuthKind::ENTRA, AuthKind::AWS_IAM] {
        let mut stored = workspace.store.get("catalog").unwrap();
        stored.auth = auth;
        stored.ssh = Some(ssh("blocked-bastion"));
        stored.options.insert("sslrootcert".into(), "private-unavailable-certificate.pem".into());
        workspace.store.put("catalog", stored).unwrap();
        let before = std::fs::read(workspace.paths.connections_file()).unwrap();
        assert!(workspace.connections().telemetry_recipes("catalog").unwrap().is_empty());
        assert_eq!(std::fs::read(workspace.paths.connections_file()).unwrap(), before);
    }
    assert_eq!(credentials.0.load(Ordering::SeqCst), 0);
    assert_eq!(factories.load(Ordering::SeqCst), 0);
    assert_eq!(ssh_calls.load(Ordering::SeqCst), 0);
    assert!(workspace.ssh.routes.lock().unwrap().is_empty());
    assert!(!workspace.collection_admission_path().exists());
}

#[test]
fn child_fixture() {
    use std::io::{Read, Write};
    let Ok(mode) = std::env::var("CULPRIT_SSH_TEST_CHILD") else { return };
    match mode.as_str() {
        "identity-path" => {
            let config = SshConfig { identity_file: Some("id_ed25519".into()), ..ssh("bastion") };
            assert!(normalize_fixture(config, engine_ids::POSTGRES).unwrap_err().message.contains("'%'"));
        }
        "large" => {
            let _ = std::io::stderr().write_all(&vec![b'x'; MAX_STDERR + 1]);
        }
        "linger" => {
            let marker = PathBuf::from(std::env::var("CULPRIT_SSH_TEST_MARKER").unwrap());
            std::fs::write(marker.with_extension("ready"), "ready").unwrap();
            std::thread::sleep(Duration::from_millis(1500));
            std::fs::write(marker, "orphaned").unwrap();
        }
        "wrapper" => {
            let mut child = crate::process::test_child("ssh::tests::child_fixture").into_std();
            child
                .env("CULPRIT_SSH_TEST_CHILD", "linger")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let _ = child.spawn().unwrap().wait();
        }
        "echo" => {
            let mut bytes = [0; 4];
            std::io::stdin().read_exact(&mut bytes).unwrap();
            std::io::stdout().write_all(&bytes).unwrap();
        }
        "finish_on_eof" => {
            let mut bytes = Vec::new();
            std::io::stdin().read_to_end(&mut bytes).unwrap();
            std::thread::sleep(Duration::from_millis(80));
            std::io::stdout().write_all(b"FINAL_DATABASE_RESPONSE").unwrap();
            eprintln!("Connection closed. private-proxy-diagnostic");
        }
        "wait" => {
            std::io::stdout().write_all(b"SSH_READY").unwrap();
            let mut bytes = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut bytes);
        }
        _ => panic!("Unknown child fixture"),
    }
}

#[test]
fn destination_parsing_preserves_aliases_users_ipv6_and_explicit_ports() {
    for (input, destination, port) in [
        ("prod-bastion", "prod-bastion", None),
        ("ec2-user@bastion.example:2222", "ec2-user@bastion.example", Some(2222)),
        ("ssh://reader@bastion:22", "reader@bastion", Some(22)),
        ("reader@[::1]:2222", "reader@::1", Some(2222)),
        ("[::1]", "::1", None),
        ("reader@[2001:db8::1]:2222", "reader@2001:db8::1", Some(2222)),
        ("user@example.com@bastion", "user@example.com@bastion", None),
        ("::1", "::1", None),
    ] {
        let normalized = normalize_fixture(ssh(input), engine_ids::POSTGRES).unwrap();
        assert_eq!((normalized.destination.as_str(), normalized.port), (destination, port));
    }
    let duplicate = SshConfig { port: Some(23), ..ssh("bastion:22") };
    assert!(normalize_fixture(duplicate, engine_ids::POSTGRES).is_err());
    assert!(normalize_fixture(ssh("bastion"), engine_ids::SQLITE).is_err());
}

#[test]
fn commands_and_proxy_expansion_metacharacters_are_rejected_before_persistence() {
    for input in [
        "",
        "-oProxyCommand=bad",
        "host -oProxyCommand=bad",
        "$(touch bad)",
        "host;bad",
        "u'@host",
        "user\n@host",
        "user:password@host",
        "ssh://host/path",
        "host:0",
        "host:65536",
        "u`bad`@host",
        "host%h",
        "[bastion.example.com]",
        "[127.0.0.1]",
        "bástion.example.com",
    ] {
        assert!(normalize_fixture(ssh(input), engine_ids::POSTGRES).is_err(), "accepted {input:?}");
    }
    for host in ["host;bad", "host bad", "-host", "host\n", "%h", "[bastion]", "[127.0.0.1]", "bástion"] {
        assert!(Target::new(host, 5432).is_err());
    }
    assert_eq!(Target::new("::1", 5432).unwrap().forwarding(), "[::1]:5432");
}

#[test]
fn ipv6_destinations_use_openssh_host_syntax_and_database_hosts_are_normalized() {
    let ssh = normalize_fixture(ssh("reader@[2001:db8::1]:2222"), engine_ids::POSTGRES).unwrap();
    let command = command::configure(culprit_process::command("ssh", &[]), &ssh, &Target::new("[::1]", 5432).unwrap());
    let args: Vec<_> = command.get_args().map(|arg| arg.to_str().unwrap()).collect();
    assert!(args.ends_with(&["-W", "[::1]:5432", "--", "reader@2001:db8::1"]));
    let mut spec = ConnectionSpec { host: " [::1] ".into(), ..spec() };
    validate_spec_in(&mut spec, Some(crate::fixture_admission::fixture_engine(engine_ids::POSTGRES))).unwrap();
    assert_eq!(spec.host, "::1");
    let temp = Temp::new();
    let identity_file = temp.0.join("keys/%h.key").to_string_lossy().into_owned();
    let ssh = SshConfig { identity_file: Some(identity_file), ..ssh };
    assert!(normalize_fixture(ssh, engine_ids::POSTGRES).unwrap_err().message.contains("'%'"));
}

#[test]
fn relative_identity_paths_validate_expansion_without_changing_the_tests_working_directory() {
    let temp = Temp::new();
    let cwd = temp.0.join("literal%h");
    std::fs::create_dir(&cwd).unwrap();
    let output = crate::process::test_child("ssh::tests::child_fixture")
        .into_std()
        .env("CULPRIT_SSH_TEST_CHILD", "identity-path")
        .current_dir(cwd)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn arguments_keep_a_key_path_as_one_argument_and_disable_prompts_and_background_masters() {
    let ssh = SshConfig {
        port: Some(2222),
        identity_file: Some("key with spaces & symbols".into()),
        ..ssh("reader@bastion")
    };
    let command =
        command::configure(culprit_process::command("ssh", &[]), &ssh, &Target::new("db.example", 5432).unwrap());
    let args: Vec<_> = command.get_args().map(|arg| arg.to_str().unwrap()).collect();
    for required in [
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oClearAllForwardings=yes",
        "-oForkAfterAuthentication=no",
        "-oControlMaster=no",
        "-oPermitLocalCommand=no",
        "-a",
        "-x",
    ] {
        assert!(args.contains(&required));
    }
    assert!(args.windows(2).any(|args| args == ["-i", "key with spaces & symbols"]));
    assert!(args.ends_with(&["-W", "db.example:5432", "--", "reader@bastion"]));
    assert!(!args.iter().any(|arg| arg.contains("ControlPath=")), "An existing user-owned SSH master can be reused");
}

#[tokio::test]
async fn routes_are_shared_only_while_a_provider_owns_them_and_keep_logical_endpoints() {
    let manager = manager("echo", None);
    let (mut first, mut second) = (spec(), spec());
    attach_fixture(&manager, &mut first).unwrap();
    attach_fixture(&manager, &mut second).unwrap();
    assert_eq!(first.host, "shop.internal.example");
    assert!(first.port.is_none());
    assert!(Arc::ptr_eq(first.transport.as_ref().unwrap(), second.transport.as_ref().unwrap()));
    let endpoint = first.transport.as_ref().unwrap().endpoint(&first.host, 5432).await.unwrap();
    assert!(endpoint.address.ip().is_loopback());
    let mut socket = TcpStream::connect(endpoint.address).await.unwrap();
    socket.write_all(b"ping").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_end(&mut response)).await.unwrap().unwrap();
    assert!(response.windows(4).any(|bytes| bytes == b"ping"));
    drop(first);
    drop(second);
    tokio::task::yield_now().await;
    assert!(TcpStream::connect(endpoint.address).await.is_err(), "The forwarding port survived its last owner");
}

#[tokio::test]
async fn ssh_errors_are_available_before_tcp_eof_and_never_contain_raw_diagnostics() {
    let manager = manager("hostkey", None);
    let mut spec = spec();
    attach_fixture(&manager, &mut spec).unwrap();
    let route = spec.transport.as_ref().unwrap();
    let endpoint = route.endpoint(&spec.host, 5432).await.unwrap();
    let mut socket = TcpStream::connect(endpoint.address).await.unwrap();
    let mut ignored = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_end(&mut ignored)).await.unwrap().unwrap();
    let error = endpoint.failure().expect("SSH diagnosis was lost before driver EOF");
    assert_eq!(error.message, "SSH host key verification failed");
    assert!(!serde_json::to_string(&error).unwrap().contains("private-proxy-diagnostic"));
}

#[tokio::test]
async fn output_and_session_counts_are_bounded_without_waiting_tasks() {
    assert!(diagnostics(&vec![b'x'; MAX_STDERR + 1][..]).await.is_err());
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let manager = Manager {
        sessions: Arc::new(Semaphore::new(0)),
        factory: Arc::new(move |_, _| {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(culprit_process::command("unused", &[]))
        }),
        ..Manager::default()
    };
    let mut spec = spec();
    attach_fixture(&manager, &mut spec).unwrap();
    let route = spec.transport.as_ref().unwrap();
    let error = route.endpoint(&spec.host, 5432).await.err().unwrap();
    assert!(error.message.contains("Too many SSH"));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "A rejected session launched SSH work");
}

async fn check_cancellation(drop_provider: bool) {
    let temp = Temp::new();
    let marker = temp.0.join("orphan");
    let manager = manager("wrapper", Some(marker.clone()));
    let mut spec = spec();
    attach_fixture(&manager, &mut spec).unwrap();
    let endpoint = spec.transport.as_ref().unwrap().endpoint(&spec.host, 5432).await.unwrap();
    let owner = Arc::downgrade(spec.transport.as_ref().unwrap());
    let mut socket = TcpStream::connect(endpoint.address).await.unwrap();
    for _ in 0..500 {
        if marker.with_extension("ready").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(marker.with_extension("ready").exists(), "The proxy fixture did not start");
    if drop_provider {
        drop(spec);
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response)).await.unwrap().unwrap();
    } else {
        drop(socket);
    }
    tokio::time::sleep(Duration::from_millis(1700)).await;
    assert!(!marker.exists(), "An SSH ProxyCommand descendant survived its owner");
    if drop_provider {
        assert!(TcpStream::connect(endpoint.address).await.is_err());
    } else {
        assert!(owner.upgrade().is_some(), "The provider should retain its reusable forwarding listener");
    }
    assert_eq!(manager.sessions.available_permits(), MAX_SESSIONS);
}

#[tokio::test]
async fn dropping_the_last_provider_kills_proxy_descendants_and_releases_the_port() {
    check_cancellation(true).await;
}

#[tokio::test]
async fn canceling_a_driver_session_kills_ssh_while_the_provider_is_retained() {
    check_cancellation(false).await;
}

#[tokio::test]
async fn redirect_targets_are_capped_and_the_database_identity_remains_unchanged() {
    let manager = manager("echo", None);
    let mut spec = ConnectionSpec {
        engine: Some(engine_ids::MSSQL),
        host: "shop.database.windows.net".into(),
        ssh: Some(ssh("prod-bastion")),
        ..Default::default()
    };
    attach_fixture(&manager, &mut spec).unwrap();
    let route = spec.transport.as_ref().unwrap();
    let mut endpoints = Vec::new();
    for n in 0..MAX_ROUTE_SESSIONS {
        endpoints.push(route.endpoint(&format!("worker-{n}.database.windows.net"), 11001).await.unwrap());
    }
    assert!(route.endpoint("another.database.windows.net", 11001).await.is_err());
    assert_eq!(spec.host, "shop.database.windows.net");
}

#[test]
fn editing_ssh_preserves_cloud_authentication_and_credentials_and_failed_edits_do_not_persist() {
    let temp = Temp::new();
    let ws = crate::Workspace::open_in(&temp.0, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let saved = ws
        .connections()
        .add(crate::NewConnection {
            name: "cloud".into(),
            input: "postgres://app@shop.abc.us-east-1.rds.amazonaws.com/shop".into(),
            auth: Some(culprit_model::AuthKind::AWS_IAM),
            ..Default::default()
        })
        .unwrap();
    let changed = ws.connections().set_ssh("cloud", Some(ssh("reader@bastion:2222"))).unwrap();
    assert_eq!(changed.host, saved.host);
    assert_eq!(changed.auth, saved.auth);
    assert_eq!(changed.database, saved.database);
    assert_eq!(changed.ssh.unwrap().port, Some(2222));
    let before = std::fs::read(temp.0.join("connections.toml")).unwrap();
    assert!(ws.connections().set_ssh("cloud", Some(ssh("host;bad"))).is_err());
    assert_eq!(std::fs::read(temp.0.join("connections.toml")).unwrap(), before);
    assert!(ws.connections().set_ssh("cloud", None).unwrap().ssh.is_none());
}

#[tokio::test]
async fn testing_a_draft_uses_saved_credentials_and_preserves_the_saved_route() {
    let temp = Temp::new();
    let mut ws = crate::Workspace::open_in(&temp.0, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    ws.ssh = manager("echo", None);
    ws.connections()
        .add(crate::NewConnection {
            name: "draft".into(),
            input: "postgres://reader@db.internal/shop".into(),
            password: Some("private-db-password".into()),
            ..Default::default()
        })
        .unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let observed = seen.clone();
    let ws = ws
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec, _context| {
                    assert_eq!(spec.host, "db.internal");
                    assert_eq!(spec.password.as_ref().map(Secret::expose_secret), Some("private-db-password"));
                    assert_eq!(spec.ssh.as_ref().unwrap().destination, "test-bastion");
                    assert!(spec.transport.is_some());
                    observed.fetch_add(1, Ordering::SeqCst);
                    Err(Error::new(ErrorCode::ConnectionFailed, "test provider refused the probe"))
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let before = std::fs::read(temp.0.join("connections.toml")).unwrap();
    assert!(
        crate::tests::observe_provider(&ws, culprit_core::ProviderReadKind::Probe, async |operation| ws
            .connections()
            .probe(crate::ProbeRequest::Ssh { name: "draft", ssh: Some(ssh("test-bastion")) }, operation)
            .await)
        .await
        .is_err()
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(temp.0.join("connections.toml")).unwrap(), before);
    assert!(ws.connections().get("draft").unwrap().ssh.is_none());
}

#[tokio::test]
async fn recovery_records_the_jump_actually_used_by_a_saved_connection_probe() {
    use culprit_model::error_detail::CollectionStop;
    use culprit_protocol::CurrentRecoveryTarget;

    let temp = Temp::new();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let mut ws = crate::Workspace::open_in(&temp.0, roster.clone());
    ws.ssh.factory = Arc::new(|_, _| Ok(culprit_process::command("unused-ssh-fixture", &[])));
    ws.connections()
        .add(crate::NewConnection {
            name: "shop".into(),
            input: "postgres://reader@localhost:5432/orders".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ssh: Some(ssh("saved-private-login@saved-jump.fixture.invalid:2222")),
            ..Default::default()
        })
        .unwrap();
    let selected = Arc::new(Mutex::new(Vec::new()));
    let recorded = selected.clone();
    let ws = ws
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec, _| {
                    assert_eq!(spec.host, "localhost");
                    assert_eq!(spec.database.as_deref(), Some("orders"));
                    assert_eq!(spec.transport.is_some(), spec.ssh.is_some());
                    recorded.lock().unwrap().push(spec.ssh.clone());
                    Err(CollectionStop::CancellationUnconfirmed.error())
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let binding = ws.current_scan_recovery_route(&ws.connections().id("shop").unwrap()).unwrap().unwrap();
    let saved = RecoveryTransport::Ssh {
        draft: false,
        jump: RecoveryLabel::Named { label: "saved-jump.fixture.invalid".into() },
        port: Some(2222),
    };
    let draft = RecoveryTransport::Ssh {
        draft: true,
        jump: RecoveryLabel::Named { label: "draft-jump.fixture.invalid".into() },
        port: Some(2022),
    };
    let override_ssh = SshConfig {
        identity_file: Some(temp.0.join("private-identity-file").to_string_lossy().into_owned()),
        ..ssh("ssh://draft-private-login@draft-jump.fixture.invalid:2022")
    };
    for (test, expected) in [
        (None, saved.clone()),
        (Some(Some(override_ssh)), draft),
        (Some(None), RecoveryTransport::Direct { draft: true }),
    ] {
        let error =
            crate::tests::observe_provider(&ws, culprit_core::ProviderReadKind::Probe, async |operation| match test {
                None => ws.connections().probe(crate::ProbeRequest::Saved("shop"), operation).await,
                Some(ssh) => ws.connections().probe(crate::ProbeRequest::Ssh { name: "shop", ssh }, operation).await,
            })
            .await
            .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        let observer = crate::Workspace::open_in(&temp.0, roster.clone());
        let recovery = observer.scan_recovery_status(&binding).await.unwrap();
        assert_eq!(
            recovery.current_target,
            CurrentRecoveryTarget::Known { name: "shop".into(), matches_original: true }
        );
        assert_eq!(recovery.can_retry, !expected.uses_draft());
        let original = recovery.record.original_target.unwrap();
        assert_eq!(original.transport, expected);
        assert_eq!(original.host, RecoveryLabel::from_configured("localhost"));
        let id = recovery.record.status.observation_id.unwrap();
        let serialized = std::fs::read_to_string(observer.route_admission_path("shop").join("state.json")).unwrap();
        for secretish in ["private-login", "private-identity-file", "reader@"] {
            assert!(!serialized.contains(secretish));
        }
        if expected != saved {
            let incorrect = culprit_protocol::SavedAdmissionTarget { transport: saved.clone(), ..original.clone() };
            assert!(observer.acknowledge_scan_quiescence(&incorrect, &id).await.is_err());
        }
        observer.acknowledge_scan_quiescence(&original, &id).await.unwrap();
    }
    {
        let selected = selected.lock().unwrap();
        assert_eq!(selected[0].as_ref().unwrap().destination, "saved-private-login@saved-jump.fixture.invalid");
        let drafted = selected[1].as_ref().unwrap();
        assert_eq!(drafted.destination, "draft-private-login@draft-jump.fixture.invalid");
        assert_eq!(drafted.port, Some(2022));
        assert!(drafted.identity_file.as_deref().is_some_and(|path| path.ends_with("private-identity-file")));
        assert!(selected[2].is_none());
    }
    assert!(ws.collection_admission_summary().await.unwrap().is_empty());
}

/// An isolated OpenSSH server and PostgreSQL with a trusted, DNS-only `localhost` certificate are required.
/// The test uses its own SSH configuration and known_hosts; it never changes the user's SSH files.
#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires the private OpenSSH fixture from dev/smoke-providers.py"]
async fn real_openssh_preserves_strict_tls_identity_and_rejects_a_mismatched_hostname() {
    let config = std::env::var("CULPRIT_SSH_LIVE_CONFIG").unwrap();
    let port = std::env::var("CULPRIT_SSH_LIVE_PG_PORT").unwrap();
    let ca = std::env::var("CULPRIT_SSH_LIVE_CA").unwrap();
    let executable = std::path::PathBuf::from(std::env::var_os("CULPRIT_SSH_LIVE_EXECUTABLE").unwrap());
    assert!(executable.is_absolute() && executable.is_file(), "fixture SSH must be an explicit executable");
    let temp = Temp::new();
    let mut ws = crate::Workspace::open_in(&temp.0, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    ws.ssh.factory = Arc::new(move |ssh, target| {
        let mut command = culprit_process::command_with_env_sets(&executable, &[culprit_process::BASE_ENV, &["PATH"]]);
        command
            .args(["-F", &config, "-o", "IdentityAgent=none"])
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_AGENT_PID");
        Ok(command::configure(command, ssh, target))
    });
    for (name, host) in [("valid", "localhost"), ("mismatch", "127.0.0.1")] {
        ws.connections()
            .add(crate::NewConnection {
                name: name.into(),
                input: format!("postgres://ssh_fixture@{host}:{port}/ssh_fixture?sslmode=verify-full&sslrootcert={ca}")
                    .into(),
                password: Some("fixture-only-password".into()),
                ssh: Some(ssh("fixture-bastion")),
                ..Default::default()
            })
            .unwrap();
    }
    let server = crate::tests::observe_provider(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(crate::ProbeRequest::Saved("valid"), operation).await
    })
    .await
    .unwrap();
    assert_eq!(server.database, "ssh_fixture");
    let result = ws.execution().run_read("valid", "SELECT 42 AS answer", 10).await.unwrap();
    assert_eq!(result.rows[0][0], serde_json::json!(42));
    let error = crate::tests::observe_provider(&ws, culprit_core::ProviderReadKind::Probe, async |operation| {
        ws.connections().probe(crate::ProbeRequest::Saved("mismatch"), operation).await
    })
    .await
    .expect_err("The certificate only covers localhost, never its IP");
    assert_eq!(error.code, ErrorCode::ConnectionFailed);
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::ConnectionSecurity));
    assert_eq!(error.message_source(), culprit_model::message!("provider.pgwire.connect.tls_failed"));
    assert_eq!(
        error.hint_source(),
        Some(culprit_model::message!("provider.pgwire.connect.untrusted_certificate_hint"))
    );
    assert_eq!(ws.connections().get("valid").unwrap().host, "localhost");
}

#[tokio::test]
async fn parallel_dials_keep_their_diagnoses_and_capacity_rejection_cannot_clobber_them() {
    let calls = AtomicUsize::new(0);
    let manager = Manager {
        factory: Arc::new(move |_, _| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(culprit_process::command("unused-preflight", &[]))
            } else {
                Err(command::failure(if n == 1 { b"Host key verification failed" } else { b"Permission denied" }))
            }
        }),
        ..Manager::default()
    };
    let mut spec = spec();
    attach_fixture(&manager, &mut spec).unwrap();
    let route = spec.transport.as_ref().unwrap();
    let a = route.endpoint(&spec.host, 5432).await.unwrap();
    let b = route.endpoint(&spec.host, 5432).await.unwrap();
    let read = async |endpoint: &ConnectionEndpoint| {
        let mut stream = TcpStream::connect(endpoint.address).await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes)).await.unwrap().unwrap();
        endpoint.failure().expect("A parallel dial erased this attempt's SSH diagnosis")
    };
    let (a_error, b_error) = tokio::join!(read(&a), read(&b));
    assert_ne!(a_error.message, b_error.message);
    let mut pending = Vec::new();
    for _ in 0..MAX_ROUTE_SESSIONS {
        pending.push(route.endpoint(&spec.host, 5432).await.unwrap());
    }
    assert!(route.endpoint(&spec.host, 5432).await.is_err());
    assert_eq!(a.failure().unwrap().message, a_error.message);
    assert!(pending.iter().all(|endpoint| endpoint.failure().is_none()));
    let database_error = Error::new(ErrorCode::ConnectionFailed, "too many database connections");
    assert_eq!(
        culprit_protocol::connection::transport_error(pending.first(), database_error.clone()).message,
        database_error.message
    );
    drop(pending);
    tokio::task::yield_now().await;
    assert_eq!(manager.sessions.available_permits(), MAX_SESSIONS);
}

#[tokio::test]
async fn half_close_drains_the_final_response_and_database_bytes_take_priority_over_ssh_stderr() {
    let manager = manager("finish_on_eof", None);
    let mut spec = spec();
    attach_fixture(&manager, &mut spec).unwrap();
    let endpoint = spec.transport.as_ref().unwrap().endpoint(&spec.host, 5432).await.unwrap();
    let mut stream = TcpStream::connect(endpoint.address).await.unwrap();
    stream.write_all(b"query").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut bytes)).await.unwrap().unwrap();
    assert!(bytes.windows(b"FINAL_DATABASE_RESPONSE".len()).any(|w| w == b"FINAL_DATABASE_RESPONSE"));
    assert!(endpoint.failure().is_none(), "SSH stderr overrode the database protocol response");
}

// What a person reads about an SSH route, word for word: its messages come from locales/en.json.
#[test]
fn ssh_settings_that_cannot_be_used_say_why_in_english() {
    let said = |config: SshConfig, engine: EngineId| normalize_fixture(config, engine).unwrap_err();
    assert_eq!(
        said(ssh("bastion"), engine_ids::SQLITE).message,
        "SSH forwarding is available for server databases; SQLite opens a local file"
    );
    assert_eq!(
        said(ssh("-x@bastion"), engine_ids::POSTGRES).message,
        "The SSH user name contains unsupported characters"
    );
    assert_eq!(
        said(ssh("bastion"), engine_ids::CLICKHOUSE).message,
        "SSH forwarding is not supported for ClickHouse connections"
    );
    assert_eq!(said(ssh("[::1"), engine_ids::POSTGRES).message, "The SSH IPv6 address needs a closing bracket");
    let e = said(ssh("bad host!"), engine_ids::POSTGRES);
    assert_eq!(e.message, "Enter an SSH host alias or [user@]hostname");
    assert_eq!(
        e.hint.as_deref(),
        Some("Brackets require an IPv6 address. SSH options, commands and passwords do not belong here.")
    );
    assert_eq!(said(ssh("bastion:0"), engine_ids::POSTGRES).message, "The SSH port must be between 1 and 65535");
    assert_eq!(
        said(SshConfig { port: Some(2222), ..ssh("bastion:22") }, engine_ids::POSTGRES).message,
        "The SSH host and port field specify different ports"
    );
    assert_eq!(
        said(SshConfig { port: Some(0), ..ssh("bastion") }, engine_ids::POSTGRES).message,
        "The SSH port must be between 1 and 65535"
    );
    assert_eq!(
        said(SshConfig { identity_file: Some("key\u{7}".into()), ..ssh("bastion") }, engine_ids::POSTGRES).message,
        "The SSH identity file path contains unsupported characters"
    );
    let e = said(SshConfig { identity_file: Some("/keys/%h".into()), ..ssh("bastion") }, engine_ids::POSTGRES);
    assert_eq!(e.message, "The SSH identity file path cannot contain '%' characters");
    assert_eq!(
        e.hint.as_deref(),
        Some("Choose a file without OpenSSH expansion tokens, or configure IdentityFile in your SSH configuration")
    );
    assert_eq!(
        config::Target::new("", 5432).unwrap_err().message,
        "SSH forwarding needs a database hostname or IP address and a nonzero TCP port"
    );
    assert_eq!(t!("engine.ssh.target_refused"), "Refusing to forward this SSH tunnel to an unapproved target");
    let mut unknown = ConnectionSpec { engine: None, ..spec() };
    assert_eq!(
        validate_spec_in(&mut unknown, None).unwrap_err().message,
        "Choose a database engine before configuring SSH"
    );
    let e = busy("Too many SSH database routes are active");
    assert_eq!(e.hint.as_deref(), Some("Finish or cancel another SSH operation, then retry"));

    let failed = |stderr: &str| {
        let e = command::failure(stderr.as_bytes());
        (e.message, e.hint.unwrap_or_default())
    };
    assert_eq!(
        failed("command-line line 0: Bad configuration option: forkafterauthentication"),
        (
            "The installed OpenSSH client does not support the required options".into(),
            "Update the OpenSSH client, then retry".into()
        )
    );
    assert_eq!(
        failed("Host key verification failed."),
        (
            "SSH host key verification failed".into(),
            "Verify the bastion's fingerprint and trust it with ssh in a terminal, then retry. Culprit requires a \
             trusted host key and never accepts a changed key."
                .into()
        )
    );
    assert_eq!(
        failed("app@bastion: Permission denied (publickey)."),
        (
            "SSH authentication failed".into(),
            "Check the SSH user and identity file. Unlock or load encrypted keys in your OpenSSH agent, and confirm \
             the host alias works with ssh in a terminal."
                .into()
        )
    );
    assert_eq!(
        failed("channel 0: open failed: administratively prohibited: open failed"),
        (
            "The SSH server refused database forwarding".into(),
            "Ask the bastion administrator to allow TCP forwarding to this database endpoint.".into()
        )
    );
    assert_eq!(
        failed("ssh: Could not resolve hostname bastion: nodename nor servname provided"),
        (
            "SSH could not reach the bastion or database".into(),
            "Check the SSH host alias, VPN and database endpoint. The database hostname must be reachable from the \
             bastion."
                .into()
        )
    );
    assert_eq!(
        failed("kex_exchange_identification: read: Connection reset by peer"),
        (
            "SSH forwarding failed".into(),
            "Check the SSH host alias and agent in a terminal. Culprit uses noninteractive OpenSSH and requires a \
             trusted host key."
                .into()
        )
    );
}

#[tokio::test]
async fn refusal_paths_never_materialize_certs_invoke_ssh_factory_or_clean_passwords() {
    use culprit_model::{AuthKind, Environment, error::ErrorCode};
    use std::sync::Arc;

    #[derive(Default)]
    struct CountingSecrets {
        inner: crate::secrets::Memory,
        gets: AtomicUsize,
        deletes: AtomicUsize,
    }
    impl crate::secrets::SecretStore for CountingSecrets {
        fn get(&self, account: &str) -> Result<Option<Secret>> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(account)
        }
        fn set(&self, account: &str, secret: &Secret) -> Result<()> {
            self.inner.set(account, secret)
        }
        fn delete(&self, account: &str) -> Result<()> {
            self.deletes.fetch_add(1, Ordering::SeqCst);
            self.inner.delete(account)
        }
    }
    struct CountingTokens {
        kind: AuthKind,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl culprit_auth::DatabaseTokenProvider for CountingTokens {
        fn auth_kind(&self) -> AuthKind {
            self.kind.clone()
        }
        async fn database_token(
            &self,
            _: culprit_auth::DatabaseTokenRequest<'_>,
        ) -> Result<culprit_auth::DatabaseCredential> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("refusal path must not mint tokens"))
        }
    }

    static NO_DRIVER_ID: EngineId = EngineId::from_static("fixture-ssh-nodriver");
    static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
    let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
        let base = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
        Box::leak(Box::new(culprit_model::Profile {
            id: &NO_DRIVER_ID,
            debug_name: "FixtureSshNoDriver",
            products: base.products,
            connection: base.connection,
            plan: base.plan,
            grammar: base.grammar,
            wire_sql_syntax: base.wire_sql_syntax,
            catalog: base.catalog,
            capabilities: base.capabilities,
            reporting: base.reporting,
        }))
    });

    let cases: Vec<(&str, EngineId, AuthKind, culprit_model::Roster)> = vec![
        (
            "unknown-auth-kind",
            engine_ids::POSTGRES,
            AuthKind::parse("unregistered-idp").unwrap(),
            culprit_portable_roster::builtin_roster(),
        ),
        ("mssql-none", engine_ids::MSSQL, AuthKind::NONE, culprit_portable_roster::builtin_roster()),
        ("mssql-aws-iam", engine_ids::MSSQL, AuthKind::AWS_IAM, culprit_portable_roster::builtin_roster()),
        ("clickhouse-entra", engine_ids::CLICKHOUSE, AuthKind::ENTRA, culprit_portable_roster::builtin_roster()),
        ("yugabyte-aws-iam", engine_ids::YUGABYTE, AuthKind::AWS_IAM, culprit_portable_roster::builtin_roster()),
        ("sqlite-password", engine_ids::SQLITE, AuthKind::PASSWORD, culprit_portable_roster::builtin_roster()),
        (
            "excluded-roster-engine",
            engine_ids::POSTGRES,
            AuthKind::ENTRA,
            culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap(),
        ),
        (
            "missing-driver-engine",
            NO_DRIVER_ID.clone(),
            AuthKind::PASSWORD,
            culprit_model::Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap(),
        ),
    ];

    for (label, engine, auth, roster) in cases {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(CountingSecrets::default());
        let seed_ws = crate::Workspace::open_in(dir.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(secrets.clone())
            .unwrap();
        seed_ws
            .connections()
            .add(crate::NewConnection {
                name: "target".into(),
                input: "postgres://canary_user:canary-pw-secret@canary-host.invalid:5432/shop".into(),
                auth: Some(AuthKind::PASSWORD),
                ssh: Some(ssh("canary-bastion.invalid")),
                ..Default::default()
            })
            .unwrap();
        let mut stored = seed_ws.store.get("target").unwrap();
        let staged_account = stored.password_account.clone().unwrap();
        // Leave an unclaimed password account so try_clean_passwords(None) would delete from SecretStore if reached.
        stored.password_account = None;
        stored.engine = engine.clone();
        stored.auth = auth.clone();
        stored.options.insert("sslrootcert".into(), culprit_model::cloud::aws::RDS_CA.into());
        if engine == engine_ids::SQLITE {
            stored.ssh = None;
        }
        seed_ws.store.put("target", stored).unwrap();
        assert_eq!(seed_ws.store.unclaimed_password_accounts().unwrap(), vec![staged_account]);

        let ssh_calls = Arc::new(AtomicUsize::new(0));
        let ssh_counter = ssh_calls.clone();
        let token_calls = Arc::new(AtomicUsize::new(0));
        // A token provider is registered on every case so `token_calls` stays a live check. Registration refuses the
        // PASSWORD and NONE kinds, so those cases register a token kind the connection does not use.
        let token_kind = if auth.uses_token_provider() { auth.clone() } else { AuthKind::ENTRA };
        let mut ws = crate::Workspace::open_in(dir.path(), Arc::new(roster))
            .with_secrets(secrets.clone())
            .unwrap()
            .with_database_tokens(Arc::new(CountingTokens { kind: token_kind, calls: token_calls.clone() }))
            .unwrap();
        ws.ssh = Manager {
            factory: Arc::new(move |_, _| {
                ssh_counter.fetch_add(1, Ordering::SeqCst);
                Err(Error::internal("refusal path must not open SSH tunnel"))
            }),
            ..Manager::default()
        };

        let gets_before = secrets.gets.load(Ordering::SeqCst);
        let deletes_before = secrets.deletes.load(Ordering::SeqCst);

        let provider_err = ws
            .connections()
            .provider("target")
            .await
            .err()
            .unwrap_or_else(|| panic!("{label}: provider() must refuse"));
        assert!(
            matches!(provider_err.code, ErrorCode::Unsupported | ErrorCode::InvalidInput),
            "{label}: {provider_err:?}"
        );

        let obs = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).unwrap();
        let settings_call = ws
            .connections()
            .probe(
                crate::ProbeRequest::Settings {
                    name: "target",
                    settings: &crate::ConnectionSettings { environment: Environment::Production, security: None },
                },
                obs.operation().unwrap(),
            )
            .await
            .unwrap();
        assert!(settings_call.into_result().is_err(), "{label}: test_connection_settings_in must refuse");

        let obs = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).unwrap();
        let ssh_call = ws
            .connections()
            .probe(
                crate::ProbeRequest::Ssh {
                    name: "target",
                    ssh: (engine != engine_ids::SQLITE).then(|| ssh("canary-bastion.invalid")),
                },
                obs.operation().unwrap(),
            )
            .await
            .unwrap();
        assert!(ssh_call.into_result().is_err(), "{label}: test_ssh_in must refuse");

        let draft = crate::NewConnection {
            name: "draft".into(),
            input: if engine == engine_ids::SQLITE {
                "/tmp/canary-shop.sqlite3?sslrootcert=rds".into()
            } else {
                "canary-host.invalid:5432".into()
            },
            engine: Some(engine.clone()),
            database: Some("shop".into()),
            auth: Some(auth.clone()),
            ssh: (engine != engine_ids::SQLITE).then(|| ssh("canary-bastion.invalid")),
            ..Default::default()
        };
        let obs = ws.begin_provider_read(culprit_core::ProviderReadKind::Probe).unwrap();
        let draft_call =
            ws.connections().probe(crate::ProbeRequest::Draft(&draft), obs.operation().unwrap()).await.unwrap();
        assert!(draft_call.into_result().is_err(), "{label}: test_connection_in must refuse");

        assert!(!dir.path().join("certs").exists(), "{label}: refusal must not materialize CA bundle");
        assert_eq!(ssh_calls.load(Ordering::SeqCst), 0, "{label}: refusal must not invoke SSH factory");
        assert_eq!(secrets.gets.load(Ordering::SeqCst), gets_before, "{label}: refusal must not read SecretStore");
        assert_eq!(
            secrets.deletes.load(Ordering::SeqCst),
            deletes_before,
            "{label}: refusal must not trigger try_clean_passwords"
        );
        assert_eq!(token_calls.load(Ordering::SeqCst), 0, "{label}: refusal must not mint tokens");
    }
}

#[tokio::test]
async fn ssh_route_endpoint_enforces_configured_destination_engine_redirect_policy_and_forbidden_addresses() {
    fn assert_no_host_leak(error: &Error, host: &str) {
        assert!(!error.message.contains(host), "message leaked {host}: {error:?}");
        assert!(error.hint.as_deref().is_none_or(|h| !h.contains(host)), "hint leaked {host}: {error:?}");
        assert!(!format!("{error:?}").contains(host), "debug leaked {host}: {error:?}");
        assert!(!serde_json::to_string(error).unwrap().contains(host), "json leaked {host}: {error:?}");
        assert!(
            culprit_model::error::local_operation_error_detail(error).is_none_or(|d| !d.contains(host)),
            "native detail leaked {host}: {error:?}"
        );
    }

    let manager = manager("echo", None);

    // 1. PostgreSQL has no redirect policy: only the exact configured host + port is admitted.
    let mut pg = spec();
    attach_fixture(&manager, &mut pg).unwrap();
    let pg_route = pg.transport.as_ref().unwrap();
    assert!(pg_route.endpoint("shop.internal.example", 5432).await.is_ok());
    for (host, port) in [
        ("shop.internal.example", 5433),
        ("other.internal.example", 5432),
        ("worker-0.database.windows.net", 11001),
        ("169.254.169.254", 80),
        ("127.0.0.1", 5432),
    ] {
        let err = pg_route
            .endpoint(host, port)
            .await
            .err()
            .unwrap_or_else(|| panic!("postgres SSH route must refuse forwarding to {host}:{port}"));
        assert_no_host_leak(&err, host);
    }

    // 2. User-configured loopback destination behind a bastion remains allowed on its exact port,
    //    but forwarding elsewhere is still refused.
    let mut local_behind_bastion = ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "127.0.0.1".into(),
        port: Some(5432),
        ssh: Some(ssh("prod-bastion")),
        ..Default::default()
    };
    attach_fixture(&manager, &mut local_behind_bastion).unwrap();
    let local_route = local_behind_bastion.transport.as_ref().unwrap();
    assert!(local_route.endpoint("127.0.0.1", 5432).await.is_ok());
    let err = local_route.endpoint("127.0.0.1", 5433).await.err().expect("different port must be refused");
    assert_no_host_leak(&err, "127.0.0.1");
    let err = local_route.endpoint("169.254.169.254", 80).await.err().expect("IMDS must be refused");
    assert_no_host_leak(&err, "169.254.169.254");

    // 3. Azure SQL (MSSQL cloud origin): same declared cloud suffix is admitted; cross-cloud, lookalikes,
    //    external hosts, forbidden addresses, and port 0 are refused (even with ReadOnly intent).
    let mut azure = ConnectionSpec {
        engine: Some(engine_ids::MSSQL),
        host: "shop.database.windows.net".into(),
        ssh: Some(ssh("prod-bastion")),
        ..Default::default()
    };
    azure.options.insert("applicationIntent".into(), "ReadOnly".into());
    attach_fixture(&manager, &mut azure).unwrap();
    let azure_route = azure.transport.as_ref().unwrap();
    assert!(azure_route.endpoint("shop.database.windows.net", 1433).await.is_ok());
    assert!(azure_route.endpoint("tr5.westeurope1-a.worker.database.windows.net", 11001).await.is_ok());
    for (host, port) in [
        ("worker.database.usgovcloudapi.net", 11001),
        ("worker.database.chinacloudapi.cn", 11001),
        ("worker.sql.azuresynapse.net", 11001),
        ("database.windows.net.evil.example", 11001),
        ("evildatabase.windows.net", 11001),
        (".database.windows.net", 11001),
        ("shop..database.windows.net", 11001),
        ("attacker.example", 1433),
        ("169.254.169.254", 80),
        ("worker.database.windows.net", 0),
    ] {
        let err = azure_route
            .endpoint(host, port)
            .await
            .err()
            .unwrap_or_else(|| panic!("Azure SQL SSH route must refuse forwarding to {host}:{port}"));
        assert_no_host_leak(&err, host);
    }

    // 4. On-prem SQL Server without ReadOnly intent refuses every redirect target.
    let mut onprem_rw = ConnectionSpec {
        engine: Some(engine_ids::MSSQL),
        host: "sql01.corp.local".into(),
        port: Some(1433),
        ssh: Some(ssh("prod-bastion")),
        ..Default::default()
    };
    attach_fixture(&manager, &mut onprem_rw).unwrap();
    let onprem_rw_route = onprem_rw.transport.as_ref().unwrap();
    assert!(onprem_rw_route.endpoint("sql01.corp.local", 1433).await.is_ok());
    for (host, port) in [("sql02.corp.local", 1433), ("169.254.169.254", 80), ("sql01.corp.local", 1434)] {
        let err = onprem_rw_route
            .endpoint(host, port)
            .await
            .err()
            .unwrap_or_else(|| panic!("non-ReadOnly MSSQL SSH route must refuse redirect to {host}:{port}"));
        assert_no_host_leak(&err, host);
    }

    // 5. On-prem SQL Server WITH ReadOnly intent admits a normal secondary host,
    //    does NOT share a route with the non-ReadOnly connection, and STILL refuses
    //    every loopback, link-local, unspecified, IPv4-mapped IPv6, localhost, and port-0 target.
    let mut onprem_ro = ConnectionSpec {
        engine: Some(engine_ids::MSSQL),
        host: "sql01.corp.local".into(),
        port: Some(1433),
        ssh: Some(ssh("prod-bastion")),
        ..Default::default()
    };
    onprem_ro.options.insert("applicationIntent".into(), "ReadOnly".into());
    attach_fixture(&manager, &mut onprem_ro).unwrap();
    let onprem_ro_route = onprem_ro.transport.as_ref().unwrap();
    assert!(!Arc::ptr_eq(onprem_rw_route, onprem_ro_route), "ReadOnly route must not be shared with ReadWrite");
    assert!(onprem_ro_route.endpoint("sql01.corp.local", 1433).await.is_ok());
    assert!(onprem_ro_route.endpoint("sql02.corp.local", 1433).await.is_ok());
    assert!(onprem_rw_route.endpoint("sql02.corp.local", 1433).await.is_err());

    for (host, port) in [
        ("169.254.169.254", 80),
        ("169.254.0.1", 1433),
        ("127.0.0.1", 1433),
        ("127.0.0.2", 22),
        ("0.0.0.0", 1433),
        ("0.1.2.3", 1433),
        ("::1", 1433),
        ("[::1]", 1433),
        ("fe80::1", 1433),
        ("[fe80::1]", 1433),
        ("febf::1", 1433),
        ("::", 1433),
        ("[::]", 1433),
        ("::ffff:127.0.0.1", 1433),
        ("[::ffff:127.0.0.1]", 1433),
        ("::ffff:169.254.169.254", 80),
        ("[::ffff:169.254.169.254]", 80),
        ("::ffff:0.0.0.0", 1433),
        ("[::ffff:0.0.0.0]", 1433),
        ("::ffff:0.1.2.3", 1433),
        ("[::ffff:0.1.2.3]", 1433),
        ("::0.1.2.3", 1433),
        ("::ffff:7f00:1", 1433),
        ("::ffff:a9fe:a9fe", 80),
        ("::ffff:0:0", 1433),
        ("localhost", 1433),
        ("LOCALHOST", 1433),
        ("localhost.", 1433),
        ("sub.localhost", 1433),
        ("sub.localhost.", 1433),
        ("127.1", 1433),
        ("2130706433", 1433),
        ("0x7f000001", 1433),
        ("0177.0.0.1", 1433),
        ("sql02.corp.local", 0),
    ] {
        let err =
            onprem_ro_route.endpoint(host, port).await.err().unwrap_or_else(|| {
                panic!("ReadOnly MSSQL SSH route must refuse forbidden redirect target {host}:{port}")
            });
        assert_no_host_leak(&err, host);
    }
}
