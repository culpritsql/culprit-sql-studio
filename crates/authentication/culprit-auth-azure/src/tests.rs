use super::{
    Audience, AzureCredential, AzureProfile, AzureProfileProvider, FAILURE_BACKOFF, IdentityConfig, IdentityEndpoint,
    MAX_CONFIGURATION_BYTES, Moment, PROFILE_KIND, endpoint, parse_token, test_engine,
};
use culprit_model::{ErrorCode, Result};
use endpoint::{IdentityReply, IdentityRequest};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};

struct Script {
    replies: Mutex<VecDeque<Result<IdentityReply>>>,
    requests: Mutex<Vec<(String, Option<culprit_model::Secret>)>>,
    /// Each reply needs one permit.
    allowed: Semaphore,
}
impl Script {
    fn new(replies: Vec<Result<IdentityReply>>) -> Arc<Self> {
        let allowed = Semaphore::new(replies.len());
        Arc::new(Self { replies: Mutex::new(replies.into()), requests: Mutex::new(Vec::new()), allowed })
    }
}
/// A renewal that nobody waits for has had its turn.
async fn renewed() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}
#[async_trait::async_trait]
impl IdentityEndpoint for Script {
    async fn request(&self, request: IdentityRequest) -> Result<IdentityReply> {
        let assertion = match request.config {
            IdentityConfig::WorkloadIdentity { token_file, .. } => Some(endpoint::read_assertion(&token_file)?),
            IdentityConfig::ManagedIdentity { .. } => None,
        };
        self.requests.lock().unwrap().push((request.audience.resource().into(), assertion));
        self.allowed.acquire().await.unwrap().forget();
        self.replies.lock().unwrap().pop_front().expect("unexpected identity request")
    }
}
fn reply(token: &str, lifetime: u64) -> Result<IdentityReply> {
    Ok(IdentityReply::from_json(
        200,
        serde_json::json!({"access_token":token,"token_type":"Bearer","expires_in":lifetime}),
    ))
}
fn workload(path: &std::path::Path) -> IdentityConfig {
    IdentityConfig::WorkloadIdentity {
        tenant_id: "00000000-0000-0000-0000-000000000001".into(),
        client_id: "00000000-0000-0000-0000-000000000002".into(),
        token_file: path.into(),
    }
}

#[tokio::test]
async fn identity_worker_uses_the_callers_language_for_assertion_errors() {
    let directory = tempfile::tempdir().unwrap();
    let request =
        IdentityRequest { config: workload(&directory.path().join("missing")), audience: Audience::storage() };
    let french = culprit_model::i18n::LanguageContext::try_new("fr").unwrap();
    let failure = french.run_async(endpoint::HttpEndpoint.request(request)).await.err().expect("missing assertion");
    assert_eq!(failure.code, ErrorCode::AuthFailed);
    let expected = french.run(|| culprit_model::t!("engine.identity.assertion_unavailable"));
    assert_ne!(expected, culprit_model::t!("engine.identity.assertion_unavailable"));
    assert_eq!(failure.message, expected);
}

#[tokio::test(start_paused = true)]
async fn token_refresh_reopens_rotated_assertions_and_keeps_audience_caches_separate() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    std::fs::write(&path, "projected-assertion-one").unwrap();
    let endpoint =
        Script::new(vec![reply("sql-token-one", 100), reply("storage-token", 100), reply("sql-token-two", 100)]);
    let credential = AzureCredential::with_endpoint(workload(&path), endpoint.clone()).unwrap();
    let sql = Audience::database(test_engine("mssql")).unwrap();
    let (a, b) = tokio::join!(credential.token(&sql), credential.token(&sql));
    assert!(a.unwrap().expose_secret() == "sql-token-one", "credential did not match the fixture");
    assert!(b.unwrap().expose_secret() == "sql-token-one", "credential did not match the fixture");
    assert_eq!(endpoint.requests.lock().unwrap().len(), 1);
    assert!(
        credential.token(&Audience::storage()).await.unwrap().expose_secret() == "storage-token",
        "credential did not match the fixture"
    );
    let replacement = directory.path().join("replacement");
    std::fs::write(&replacement, "projected-assertion-two").unwrap();
    std::fs::rename(&replacement, &path).unwrap();
    tokio::time::advance(Duration::from_secs(81)).await;
    // The first one is still valid when somebody notices that it's time for the second.
    for expected in ["sql-token-one", "sql-token-two"] {
        let token = credential.token(&sql).await.unwrap();
        assert!(token.expose_secret() == expected, "credential did not match the fixture");
        renewed().await;
    }
    let requests = endpoint.requests.lock().unwrap();
    assert_eq!(requests[0].0, sql.resource());
    assert!(
        requests[0].1.as_ref().unwrap().expose_secret() == "projected-assertion-one",
        "credential did not match the fixture"
    );
    assert_eq!(requests[1].0, Audience::storage().resource());
    assert_eq!(requests[2].0, sql.resource());
    assert!(
        requests[2].1.as_ref().unwrap().expose_secret() == "projected-assertion-two",
        "credential did not match the fixture"
    );
}

#[tokio::test(start_paused = true)]
async fn identity_errors_are_bounded_sanitized_and_retried_after_backoff_without_other_credentials() {
    let endpoint = Script::new(vec![
        Ok(IdentityReply::from_json(401, serde_json::json!({"error_description":"private-assertion-canary"}))),
        reply("refreshed-token", 100),
    ]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    for _ in 0..4 {
        let error = credential.token(&Audience::storage()).await.err().expect("credential refused");
        assert_eq!(error.code, ErrorCode::AuthFailed);
        assert!(!error.message.contains("private-assertion-canary"));
    }
    assert_eq!(endpoint.requests.lock().unwrap().len(), 1);
    tokio::time::advance(FAILURE_BACKOFF).await;
    assert!(
        credential.token(&Audience::storage()).await.unwrap().expose_secret() == "refreshed-token",
        "credential did not match the fixture"
    );
    assert_eq!(endpoint.requests.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_failed_refresh_leaves_the_old_token_in_use_until_it_expires_and_no_longer() {
    let refused = || Ok(IdentityReply::from_json(503, serde_json::json!({})));
    let endpoint = Script::new(vec![reply("old-token", 100), refused(), refused(), refused(), reply("new-token", 100)]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    let started = Instant::now();
    let requests = || endpoint.requests.lock().unwrap().len();
    // The refresh is due after 80 seconds, and a failed one is repeated after 5.
    for (second, expected, asked) in [
        (0, Some("old-token"), 1),
        (81, Some("old-token"), 2),
        (83, Some("old-token"), 2),
        (97, Some("old-token"), 3),
        (99, Some("old-token"), 3),
        (100, None, 3),
        (103, None, 4),
        (110, Some("new-token"), 5),
    ] {
        tokio::time::sleep_until(started + Duration::from_secs(second)).await;
        let token = credential.token(&Audience::storage()).await;
        assert!(token.ok().as_ref().map(|token| token.expose_secret()) == expected, "second {second}");
        renewed().await;
        assert_eq!(requests(), asked, "second {second}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_caller_without_a_valid_token_waits_for_the_next_one() {
    let endpoint = Script::new(vec![reply("old-token", 100), reply("new-token", 100)]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    let audience = Audience::storage();
    let started = Instant::now();
    credential.token(&audience).await.unwrap();
    endpoint.allowed.acquire().await.unwrap().forget();
    // The identity service doesn't answer from here on.
    for seconds in [81, 90, 99] {
        tokio::time::sleep_until(started + Duration::from_secs(seconds)).await;
        let (first, second) = tokio::join!(credential.token(&audience), credential.token(&audience));
        for token in [first, second] {
            assert!(token.unwrap().expose_secret() == "old-token", "credential did not match the fixture");
        }
        renewed().await;
        assert_eq!((endpoint.requests.lock().unwrap().len(), started.elapsed().as_secs()), (2, seconds));
    }
    tokio::time::sleep_until(started + Duration::from_secs(100)).await;
    let answer = async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        endpoint.allowed.add_permits(1);
    };
    let (first, second, ()) = tokio::join!(credential.token(&audience), credential.token(&audience), answer);
    for token in [first, second] {
        assert!(token.unwrap().expose_secret() == "new-token", "credential did not match the fixture");
    }
    assert_eq!((endpoint.requests.lock().unwrap().len(), started.elapsed().as_secs()), (2, 110));
}

/// Nothing else notices the pause, because the other clock stood still.
#[tokio::test(start_paused = true)]
async fn a_machine_that_was_paused_sends_no_expired_token() {
    let endpoint = Script::new(vec![reply("old-token", 100), reply("new-token", 100)]);
    let mut credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    let (paused, start) = (Arc::new(Mutex::new(Duration::ZERO)), Moment::now());
    let pause = paused.clone();
    credential.clock = Arc::new(move || {
        let now = Instant::now();
        Moment { monotonic: now, wall: start.wall + (now - start.monotonic) + *pause.lock().unwrap() }
    });
    for (seconds, expected) in [(0, "old-token"), (99, "old-token"), (100, "new-token")] {
        *paused.lock().unwrap() = Duration::from_secs(seconds);
        let token = credential.token(&Audience::storage()).await.unwrap();
        assert!(token.expose_secret() == expected, "after {seconds} seconds");
    }
    // Set back, this clock makes no token valid again.
    *paused.lock().unwrap() = Duration::ZERO;
    tokio::time::advance(Duration::from_secs(100)).await;
    assert!(endpoint.replies.lock().unwrap().is_empty());
    assert!(
        !credential
            .audience(&Audience::storage())
            .unwrap()
            .known()
            .unwrap()
            .token
            .as_ref()
            .unwrap()
            .is_valid((credential.clock)())
    );
}

/// Its time counts from the request, whichever way the reply states it.
#[test]
fn a_token_expires_when_its_reply_says_so() {
    let started = Moment { monotonic: Instant::now(), wall: std::time::UNIX_EPOCH + Duration::from_secs(1_000) };
    let after = |seconds| Moment {
        monotonic: started.monotonic + Duration::from_secs(seconds),
        wall: started.wall + Duration::from_secs(seconds),
    };
    let json = serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":100,"expires_on":"1050"});
    let parse = |now| parse_token(IdentityReply::from_json(200, json.clone()), &Audience::storage(), started, now);
    let token = parse(after(39)).unwrap();
    assert_eq!([39, 40].map(|seconds| token.is_fresh(after(seconds))), [true, false]);
    assert_eq!([49, 50].map(|seconds| token.is_valid(after(seconds))), [true, false]);
    assert!(parse(after(40)).is_err());
}

#[tokio::test]
async fn hostile_database_hosts_are_rejected_before_any_identity_request() {
    let endpoint = Script::new(vec![]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    let error = credential
        .database_token(test_engine("mssql"), "database.windows.net.attacker.example")
        .await
        .err()
        .expect("credential refused");
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert!(endpoint.requests.lock().unwrap().is_empty());
}

#[test]
fn invalid_identity_configuration_and_incomplete_token_replies_are_not_accepted() {
    assert!(AzureCredential::new(workload(std::path::Path::new("relative-token"))).is_err());
    assert!(AzureCredential::new(IdentityConfig::ManagedIdentity { client_id: Some("not-a-guid".into()) }).is_err());
    for json in [
        serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":100,"expires_on":"1"}),
        serde_json::json!({"access_token":"token","expires_in":100}),
        serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":0}),
        serde_json::json!({"access_token":"token\r\nsecret","token_type":"Bearer","expires_in":100}),
        serde_json::json!({"access_token":"token","token_type":"Bearer","expires_in":100,"resource":"https://database.windows.net/"}),
    ] {
        let now = Moment::now();
        assert!(parse_token(IdentityReply::from_json(200, json), &Audience::storage(), now, now).is_err());
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    for content in [vec![b'x'; 32769], vec![0xff], b"\n\t ".to_vec()] {
        std::fs::write(&path, content).unwrap();
        assert!(endpoint::read_assertion(&path).is_err());
    }
}

#[test]
fn identity_configuration_files_are_bounded_and_do_not_expose_bad_contents() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity.json");
    std::fs::write(&path, r#"{"kind":"managed-identity","client_id":null}"#).unwrap();
    assert!(AzureCredential::from_file(&path).is_ok());
    for content in
        [b"{\"private-config-canary\":true}".to_vec(), vec![b'x'; MAX_CONFIGURATION_BYTES as usize + 1], vec![0xff]]
    {
        std::fs::write(&path, content).unwrap();
        let error = AzureCredential::from_file(&path).err().unwrap();
        assert!(!error.message.contains("private-config-canary"));
    }
}

#[tokio::test]
async fn bearer_interface_rejects_untrusted_resources_before_acquiring_any_token() {
    let endpoint = Script::new(vec![]);
    let credential =
        AzureCredential::with_endpoint(IdentityConfig::ManagedIdentity { client_id: None }, endpoint.clone()).unwrap();
    for resource in [
        "https://attacker.example",
        "http://x.kusto.windows.net",
        "https://x.kusto.windows.net/path",
        "https://x.kusto.windows.net@attacker.example",
        "https://storage.azure.com/?token=private-canary",
    ] {
        let error = culprit_auth::BearerTokenProvider::bearer_token(&credential, resource)
            .await
            .err()
            .expect("credential refused");
        assert!(!error.message.contains("private-canary"));
    }
    assert!(endpoint.requests.lock().unwrap().is_empty());
}

#[test]
fn azure_profile_provider_declares_capabilities_and_validates_schema() {
    use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialProfileRegistry, CredentialResolver};
    use std::collections::BTreeMap;

    let mut registry = CredentialProfileRegistry::default();
    registry.register(Arc::new(AzureProfileProvider)).unwrap();

    let profiles = BTreeMap::from([(
        "azure-main".into(),
        AzureProfile::new(IdentityConfig::ManagedIdentity { client_id: None }).into_profile(),
    )]);
    let configured = ConfiguredCredentials::with_providers(&profiles, &registry).unwrap();
    assert_eq!(configured.owner_kind("azure-main").unwrap(), PROFILE_KIND);
    assert!(configured.bearer("azure-main").is_ok());
    assert!(configured.database("azure-main").is_ok());
    assert!(configured.access_keys("azure-main").is_err());
    assert!(configured.validate_password("azure-main").is_err());
    assert!(configured.validate_secret("azure-main").is_err());

    let bad_client_id = BTreeMap::from([(
        "bad".into(),
        AzureProfile::new(IdentityConfig::ManagedIdentity { client_id: Some("not-a-guid".into()) }).into_profile(),
    )]);
    assert!(ConfiguredCredentials::with_providers(&bad_client_id, &registry).is_err());

    let unknown_field: CredentialProfile = serde_json::from_value(
        serde_json::json!({"kind": "azure", "identity": {"kind": "managed-identity"}, "extra": 1}),
    )
    .unwrap();
    let with_extra = BTreeMap::from([("bad".into(), unknown_field)]);
    assert!(ConfiguredCredentials::with_providers(&with_extra, &registry).is_err());
}

#[cfg(unix)]
#[test]
fn azure_credential_from_file_and_read_assertion_harden_symlinks_fifos_and_permissions_without_leaking_canaries() {
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    };

    let dir = tempfile::tempdir().unwrap();
    let assert_no_canary = |err: &culprit_model::Error, canaries: &[&str], label: &str| {
        assert_eq!(err.code, ErrorCode::InvalidInput, "{label}");
        let display = format!("{err}");
        let debug = format!("{err:?}");
        let json = serde_json::to_string(err).unwrap();
        for canary in canaries {
            assert!(!display.contains(canary), "{label}: Display leaked {canary}: {display}");
            assert!(!debug.contains(canary), "{label}: Debug leaked {canary}: {debug}");
            assert!(!json.contains(canary), "{label}: JSON leaked {canary}: {json}");
        }
    };

    // Valid non-secret ManagedIdentity at 0o600 and 0o644 stays accepted.
    let valid_path = dir.path().join("CANARY_AZURE_VALID.json");
    let valid_json = r#"{"kind":"managed-identity","client_id":null}"#;
    std::fs::write(&valid_path, valid_json).unwrap();
    std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(AzureCredential::from_file(&valid_path).is_ok(), "0o600 must succeed");
    std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(AzureCredential::from_file(&valid_path).is_ok(), "non-secret 0o644 must stay accepted");

    // Group-writable (0o664) and world-writable (0o666) must be refused with zero path/content leak.
    for (mode, label) in [(0o664, "group-writable-0o664"), (0o666, "world-writable-0o666")] {
        let writable = dir.path().join(format!("CANARY_WRITABLE_{mode:o}.json"));
        std::fs::write(&writable, valid_json).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = AzureCredential::from_file(&writable).err().unwrap_or_else(|| panic!("{label} must be refused"));
        assert_no_canary(&err, &["CANARY_WRITABLE", "managed-identity"], label);
    }

    // Symlink to valid config file must be refused with zero path/content leak.
    let link = dir.path().join("CANARY_AZURE_LINK.json");
    symlink(&valid_path, &link).unwrap();
    let link_err = AzureCredential::from_file(&link).err().expect("symlink must be refused");
    assert_no_canary(&link_err, &["CANARY_AZURE_LINK", "CANARY_AZURE_VALID", "managed-identity"], "symlink");

    // FIFO must be refused without blocking and with zero path leak.
    let fifo = dir.path().join("CANARY_AZURE_FIFO.json");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let fifo_clone = fifo.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(AzureCredential::from_file(&fifo_clone));
    });
    let fifo_err = match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(res) => {
            let _ = handle.join();
            res.err().expect("FIFO must be refused")
        }
        Err(_) => {
            let _ = std::fs::OpenOptions::new().read(true).write(true).open(&fifo);
            let _ = handle.join();
            panic!("AzureCredential::from_file blocked on FIFO");
        }
    };
    assert_no_canary(&fifo_err, &["CANARY_AZURE_FIFO"], "fifo");

    // read_assertion: allows symlink rotation (Kubernetes projected tokens) and refuses FIFO without blocking.
    let token_real = dir.path().join("token-real");
    std::fs::write(&token_real, "projected-k8s-assertion").unwrap();
    let token_link = dir.path().join("token-link");
    symlink(&token_real, &token_link).unwrap();
    assert_eq!(endpoint::read_assertion(&token_link).unwrap().expose_secret(), "projected-k8s-assertion");

    let token_fifo = dir.path().join("token.fifo");
    let c_fifo = std::ffi::CString::new(token_fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    let token_fifo_clone = token_fifo.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(endpoint::read_assertion(&token_fifo_clone));
    });
    let assert_fifo = match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(res) => {
            let _ = handle.join();
            res
        }
        Err(_) => {
            let _ = std::fs::OpenOptions::new().read(true).write(true).open(&token_fifo);
            let _ = handle.join();
            panic!("read_assertion blocked on FIFO");
        }
    };
    assert_eq!(assert_fifo.err().expect("FIFO assertion must fail").code, ErrorCode::AuthFailed);

    // Exhaustive secret-mode gate: a secret-bearing config refuses 0o644 and accepts 0o600;
    // a non-secret config accepts 0o644 and refuses group/world-writable modes.
    assert!(!super::unix_config_mode_allowed(0o644, true));
    assert!(!super::unix_config_mode_allowed(0o640, true));
    assert!(super::unix_config_mode_allowed(0o600, true));
    assert!(super::unix_config_mode_allowed(0o644, false));
    assert!(!super::unix_config_mode_allowed(0o664, false));
    assert!(!super::unix_config_mode_allowed(0o666, false));
}
