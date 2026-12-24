use super::{ClockReading, EXPIRY_MARGIN, Endpoints, NativeAccessKeys, sts_origin};
use crate::http_fixture;
use culprit_auth::{AccessKeyCredential, AccessKeyProvider};
use culprit_model::{Error, ErrorCode, Result, Secret, t};
use std::{
    cell::Cell,
    ffi::OsString,
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{Arc, Mutex as SyncMutex},
    thread,
    time::{Duration, Instant, SystemTime},
};

const ROLE_ARN: &str = "arn:aws:iam::123456789012:role/fixture";
const REQUEST_LIMIT: Duration = Duration::from_secs(5);

fn provider(vars: &[(&str, &str)], endpoint: Option<String>) -> NativeAccessKeys {
    let vars: std::collections::BTreeMap<_, _> =
        vars.iter().map(|(key, value)| (key.to_string(), OsString::from(value))).collect();
    provider_with_environment(|name| vars.get(name).cloned(), endpoint)
}

fn provider_with_environment(
    environment: impl Fn(&str) -> Option<OsString>,
    endpoint: Option<String>,
) -> NativeAccessKeys {
    NativeAccessKeys::with_environment(
        environment,
        Endpoints::loopback(endpoint.unwrap_or_else(|| "http://127.0.0.1:0".into())),
    )
}

fn inject_clock(provider: &mut NativeAccessKeys, start: ClockReading) -> Arc<SyncMutex<ClockReading>> {
    let clock = Arc::new(SyncMutex::new(start));
    let reader = clock.clone();
    provider.clock = Arc::new(move || *reader.lock().unwrap());
    clock
}

fn listen() -> (String, TcpListener) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    (format!("http://{}", listener.local_addr().unwrap()), listener)
}

fn server(replies: Vec<(u16, String)>) -> (String, thread::JoinHandle<Vec<Secret<Vec<u8>>>>) {
    let (url, listener) = listen();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + REQUEST_LIMIT;
        replies
            .into_iter()
            .map(|(status, body)| {
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("loopback accept failed: {error}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_write_timeout(Some(REQUEST_LIMIT)).unwrap();
                let request = capture_request(&mut socket);
                write!(
                    socket,
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                request
            })
            .collect()
    });
    (url, server)
}

fn capture_request(socket: &mut TcpStream) -> Secret<Vec<u8>> {
    Secret::new(http_fixture::request(socket).unwrap_or_else(|_| panic!("could not capture the fixture request")))
}

fn request_text(request: &Secret<Vec<u8>>) -> &str {
    std::str::from_utf8(request.expose_secret()).unwrap_or_else(|_| panic!("fixture request was not UTF-8"))
}

fn expiration() -> String {
    timestamp(SystemTime::now() + Duration::from_secs(3600))
}

fn timestamp(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339()
}

fn sts_reply(key: &str, expiry: &str) -> String {
    format!(
        r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>fixture-subject</SubjectFromWebIdentityToken>
    <Credentials><SessionToken>temporary-session</SessionToken><SecretAccessKey>temporary-secret</SecretAccessKey>
      <Expiration>{expiry}</Expiration><AccessKeyId>{key}</AccessKeyId></Credentials>
  </AssumeRoleWithWebIdentityResult>
  <ResponseMetadata><RequestId>fixture-id</RequestId></ResponseMetadata>
</AssumeRoleWithWebIdentityResponse>"#
    )
}

fn metadata_replies(key: &str, expiry: &str) -> [(u16, String); 3] {
    [
        (200, "metadata-token-canary".into()),
        (200, "test-role\n".into()),
        (200, serde_json::json!({"Code":"Success","AccessKeyId":key,"SecretAccessKey":"temporary-secret", "Token":"temporary-session","Expiration":expiry}).to_string()),
    ]
}

fn assert_key(credential: &AccessKeyCredential, key: &str, secret: &str, session: Option<&str>) {
    assert!(credential.key_id.expose_secret() == key, "unexpected key ID");
    assert!(credential.secret_key.expose_secret() == secret, "unexpected secret access key");
    assert!(credential.session_token.as_ref().map(Secret::expose_secret) == session, "unexpected session token");
}

fn assert_error(error: Error, expected: &str) {
    assert_eq!(error.code, ErrorCode::AuthFailed);
    assert!(error.message == expected, "authentication did not return the expected fixed message");
    assert!(!format!("{error:?} {error}").contains("canary"), "authentication diagnostics exposed a fixture canary");
}

fn expect_keys(result: Result<AccessKeyCredential>) -> AccessKeyCredential {
    result.unwrap_or_else(|_| panic!("fixture credentials were not returned"))
}

#[tokio::test]
async fn environment_credentials_take_priority_over_web_identity_and_metadata() {
    let keys = expect_keys(
        provider(
            &[
                ("AWS_ACCESS_KEY_ID", "env-key"),
                ("AWS_SECRET_ACCESS_KEY", "env-secret"),
                ("AWS_SESSION_TOKEN", "env-session"),
                ("AWS_ROLE_ARN", ROLE_ARN),
                ("AWS_WEB_IDENTITY_TOKEN_FILE", "missing-token-file"),
            ],
            None,
        )
        .access_keys()
        .await,
    );
    assert_key(&keys, "env-key", "env-secret", Some("env-session"));
    assert!(keys.expires_at.is_none());

    let keys = expect_keys(
        provider(&[("AWS_ACCESS_KEY_ID", "env-key"), ("AWS_SECRET_ACCESS_KEY", "env-secret")], None)
            .access_keys()
            .await,
    );
    assert_key(&keys, "env-key", "env-secret", None);
}

#[tokio::test]
async fn environment_credentials_honor_the_supplied_expiration() {
    let now = ClockReading::now();
    let expiry = now.wall + Duration::from_secs(30);
    for (timestamp, accepted_expiry) in [
        (timestamp(expiry), Some(expiry)),
        (timestamp(now.wall), None),
        (timestamp(now.wall - Duration::from_secs(1)), None),
        ("invalid-expiration-canary".into(), None),
        ("+100000-01-01T00:00:00Z".into(), None),
        ("1500-01-01T00:00:00Z".into(), None),
    ] {
        let mut provider = provider(
            &[
                ("AWS_ACCESS_KEY_ID", "env-key"),
                ("AWS_SECRET_ACCESS_KEY", "env-secret"),
                ("AWS_SESSION_TOKEN", "env-session"),
                ("AWS_CREDENTIAL_EXPIRATION", &timestamp),
            ],
            None,
        );
        let clock = inject_clock(&mut provider, now);
        let result = provider.access_keys().await;
        if let Some(expiry) = accepted_expiry {
            let keys = expect_keys(result);
            assert_key(&keys, "env-key", "env-secret", Some("env-session"));
            assert_eq!(keys.expires_at, Some(expiry));
            clock.lock().unwrap().wall = expiry;
            assert_error(
                provider.access_keys().await.err().expect("frozen keys were returned after expiry"),
                &t!("engine.aws.environment_invalid"),
            );
        } else {
            assert_error(
                result.err().expect("invalid environment expiry was accepted"),
                &t!("engine.aws.environment_invalid"),
            );
        }
    }
}

#[tokio::test]
async fn cached_and_refreshed_credentials_use_the_source_frozen_at_construction() {
    let start = ClockReading::now();
    let lifetime = Duration::from_secs(3600);
    let (url, requests) = server(
        metadata_replies("original-metadata-key", &timestamp(start.wall + lifetime))
            .into_iter()
            .chain(metadata_replies("refreshed-metadata-key", &timestamp(start.wall + lifetime * 2)))
            .collect(),
    );
    let directory = tempfile::tempdir().unwrap();
    let missing_token = directory.path().join("missing");
    let changed = Cell::new(false);
    let reads = Cell::new(0);
    let environment = |name: &str| {
        reads.set(reads.get() + 1);
        match (changed.get(), name) {
            (true, "AWS_ROLE_ARN") => Some(ROLE_ARN.into()),
            (true, "AWS_WEB_IDENTITY_TOKEN_FILE") => Some(missing_token.as_os_str().to_os_string()),
            _ => None,
        }
    };
    let mut provider = provider_with_environment(environment, Some(url));
    let reads_at_construction = reads.get();
    assert!(reads_at_construction > 0);
    let clock = inject_clock(&mut provider, start);
    assert_key(
        &expect_keys(provider.access_keys().await),
        "original-metadata-key",
        "temporary-secret",
        Some("temporary-session"),
    );
    changed.set(true);
    assert_key(
        &expect_keys(provider.access_keys().await),
        "original-metadata-key",
        "temporary-secret",
        Some("temporary-session"),
    );
    *clock.lock().unwrap() = ClockReading { monotonic: start.monotonic + lifetime, wall: start.wall + lifetime };
    assert_key(
        &expect_keys(provider.access_keys().await),
        "refreshed-metadata-key",
        "temporary-secret",
        Some("temporary-session"),
    );
    assert_eq!(reads.get(), reads_at_construction);
    assert_eq!(requests.join().unwrap().len(), 6);

    let new_provider = provider_with_environment(environment, None);
    assert_error(
        new_provider.access_keys().await.err().expect("invalid web identity unexpectedly acquired credentials"),
        &t!("engine.aws.web_identity_token_unavailable"),
    );
}

#[tokio::test]
async fn partial_environment_or_web_identity_configuration_does_not_change_identity() {
    for (variables, message) in [
        ([("AWS_ACCESS_KEY_ID", "private-canary")], t!("engine.aws.environment_invalid")),
        ([("AWS_ROLE_ARN", ROLE_ARN)], t!("engine.aws.web_identity_configuration")),
        ([("AWS_EC2_METADATA_DISABLED", "TRUE")], t!("engine.aws.metadata_disabled")),
    ] {
        let error = provider(&variables, None).access_keys().await.err().unwrap();
        assert_error(error, &message);
    }
}

#[tokio::test]
async fn web_identity_uses_unsigned_form_and_refreshes_from_rotated_token_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    write_projected_token(&path, "token-v1", "projected-one+token\n");
    let now = ClockReading::now();
    let lifetime = Duration::from_secs(3600);
    let refresh = lifetime - EXPIRY_MARGIN;
    let (url, requests) = server(vec![
        (200, sts_reply("web-key-one", &timestamp(now.wall + lifetime))),
        (200, sts_reply("web-key-two", &timestamp(now.wall + refresh + lifetime))),
    ]);
    let mut provider = provider(
        &[
            ("AWS_ROLE_ARN", ROLE_ARN),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", path.to_str().unwrap()),
            ("AWS_ROLE_SESSION_NAME", "fixture-session"),
        ],
        Some(url),
    );
    let clock = inject_clock(&mut provider, now);
    let (first, same) = tokio::join!(provider.access_keys(), provider.access_keys());
    assert_key(&expect_keys(first), "web-key-one", "temporary-secret", Some("temporary-session"));
    assert_key(&expect_keys(same), "web-key-one", "temporary-secret", Some("temporary-session"));

    let replacement = directory.path().join("replacement");
    write_projected_token(&replacement, "token-v2", "projected-two.token");
    std::fs::rename(replacement, path).unwrap();
    *clock.lock().unwrap() = ClockReading { monotonic: now.monotonic + refresh, wall: now.wall + refresh };
    let refreshed = expect_keys(provider.access_keys().await);
    assert_key(&refreshed, "web-key-two", "temporary-secret", Some("temporary-session"));
    assert_eq!(refreshed.expires_at, Some(now.wall + refresh + lifetime));

    for (request, assertion) in requests.join().unwrap().iter().zip(["projected-one+token", "projected-two.token"]) {
        let (headers, body) = request_text(request).split_once("\r\n\r\n").expect("fixture request lacked headers");
        assert!(headers.starts_with("POST / HTTP/1.1\r\n"));
        let headers = Secret::new(headers.to_ascii_lowercase());
        assert!(headers.expose_secret().contains("content-type: application/x-www-form-urlencoded"));
        assert!(!headers.expose_secret().contains("authorization:"));
        let fields: std::collections::BTreeMap<_, _> = form_urlencoded::parse(body.as_bytes()).collect();
        assert!(fields["Action"] == "AssumeRoleWithWebIdentity" && fields["Version"] == "2011-06-15");
        assert!(fields["RoleArn"] == ROLE_ARN && fields["RoleSessionName"] == "fixture-session");
        assert!(fields["WebIdentityToken"] == assertion, "unexpected projected token");
    }
}

fn write_projected_token(path: &std::path::Path, version: &str, body: &str) {
    #[cfg(unix)]
    {
        let target = path.with_file_name(version);
        std::fs::write(&target, body).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = version;
        std::fs::write(path, body).unwrap();
    }
}

#[tokio::test]
async fn remote_refresh_keeps_the_request_language_through_native_completion() {
    use culprit_model::i18n::LanguageContext;

    let (url, requests) = server(metadata_replies("metadata-key", &expiration()).into());
    let mut provider = provider(&[], Some(url));
    let french = LanguageContext::try_new("fr").unwrap();
    // The clock is consulted on the caller for cache lookup and on the worker after the fetch.
    provider.clock = Arc::new(|| {
        assert_eq!(LanguageContext::current().code(), "fr");
        ClockReading::now()
    });
    let credential = french.run_async(provider.access_keys()).await;
    requests.join().unwrap();
    assert_key(&expect_keys(credential), "metadata-key", "temporary-secret", Some("temporary-session"));
}

#[tokio::test]
async fn metadata_requires_imdsv2_and_reacquires_temporary_credentials() {
    let now = ClockReading::now();
    let lifetime = Duration::from_secs(3600);
    let idle = lifetime + Duration::from_secs(1);
    let (url, requests) = server(
        metadata_replies("metadata-key-one", &timestamp(now.wall + lifetime))
            .into_iter()
            .chain(metadata_replies("metadata-key-two", &timestamp(now.wall + idle + lifetime)))
            .collect(),
    );
    let mut provider = provider(&[], Some(url));
    let clock = inject_clock(&mut provider, now);
    assert_key(
        &expect_keys(provider.access_keys().await),
        "metadata-key-one",
        "temporary-secret",
        Some("temporary-session"),
    );
    *clock.lock().unwrap() = ClockReading { monotonic: now.monotonic + idle, wall: now.wall + idle };
    assert_key(
        &expect_keys(provider.access_keys().await),
        "metadata-key-two",
        "temporary-secret",
        Some("temporary-session"),
    );
    let requests = requests.join().unwrap();
    let (attempts, remainder) = requests.as_chunks::<3>();
    assert!(remainder.is_empty());
    for attempt in attempts {
        let token_request = request_text(&attempt[0]);
        assert!(token_request.starts_with("PUT /latest/api/token HTTP/1.1\r\n"));
        assert!(
            token_request.lines().any(|line| line.eq_ignore_ascii_case("x-aws-ec2-metadata-token-ttl-seconds: 60"))
        );
        for (request, path) in attempt[1..].iter().zip(["", "test-role"]) {
            let request = request_text(request);
            assert!(
                request.starts_with(&format!("GET /latest/meta-data/iam/security-credentials/{path} HTTP/1.1\r\n"))
            );
            assert!(
                request
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("x-aws-ec2-metadata-token: metadata-token-canary"))
            );
        }
    }
}

#[tokio::test]
async fn remote_cache_requires_both_expiry_clocks() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    std::fs::write(&path, "projected-token").unwrap();
    let start = ClockReading::now();
    let lifetime = Duration::from_secs(3600);
    for now in [
        ClockReading { monotonic: start.monotonic + lifetime, wall: start.wall - lifetime },
        ClockReading { monotonic: start.monotonic, wall: start.wall + lifetime },
    ] {
        let (url, requests) = server(vec![
            (200, sts_reply("cached-key", &timestamp(start.wall + lifetime))),
            (403, "refused-refresh-canary".into()),
        ]);
        let mut provider =
            provider(&[("AWS_ROLE_ARN", ROLE_ARN), ("AWS_WEB_IDENTITY_TOKEN_FILE", path.to_str().unwrap())], Some(url));
        let clock = inject_clock(&mut provider, start);
        assert_key(
            &expect_keys(provider.access_keys().await),
            "cached-key",
            "temporary-secret",
            Some("temporary-session"),
        );
        assert!(provider.cache.lock().await.is_some());
        *clock.lock().unwrap() = now;
        assert_error(
            provider.access_keys().await.err().expect("unusable cached credentials were returned"),
            &t!("engine.aws.web_identity_unavailable"),
        );
        assert!(provider.cache.lock().await.is_none());
        assert_eq!(requests.join().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn a_failed_refresh_leaves_the_last_keys_in_use_until_they_expire_and_no_longer() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    std::fs::write(&path, "projected-token").unwrap();
    let start = ClockReading::now();
    let lifetime = Duration::from_secs(3600);
    let expired = "2000-01-01T00:00:00Z";
    let (url, requests) = server(vec![
        (200, sts_reply("last-key", &timestamp(start.wall + lifetime))),
        (503, "refused-refresh-canary".into()),
        (200, sts_reply("expired-key-canary", expired)),
        (503, "refused-refresh-canary".into()),
        (200, sts_reply("new-key", &timestamp(start.wall + lifetime * 2))),
    ]);
    let mut provider =
        provider(&[("AWS_ROLE_ARN", ROLE_ARN), ("AWS_WEB_IDENTITY_TOKEN_FILE", path.to_str().unwrap())], Some(url));
    let clock = inject_clock(&mut provider, start);
    let refresh = lifetime - EXPIRY_MARGIN;
    for (elapsed, expected) in [
        (Duration::ZERO, Some("last-key")),
        (refresh, Some("last-key")),
        (refresh + Duration::from_secs(1), Some("last-key")),
        (lifetime - Duration::from_secs(1), Some("last-key")),
        (lifetime, None),
        (lifetime + Duration::from_secs(1), Some("new-key")),
    ] {
        *clock.lock().unwrap() = ClockReading { monotonic: start.monotonic + elapsed, wall: start.wall + elapsed };
        match (provider.access_keys().await, expected) {
            (keys, Some(key)) => assert_key(&expect_keys(keys), key, "temporary-secret", Some("temporary-session")),
            (Ok(_), None) => panic!("expired keys were returned"),
            (Err(error), None) => assert_error(error, &t!("engine.aws.web_identity_unavailable")),
        }
    }
    assert_eq!(requests.join().unwrap().len(), 5);
}

#[tokio::test]
async fn expired_web_identity_credentials_and_reply_bodies_are_never_returned() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    std::fs::write(&path, "projected-token-canary").unwrap();
    let now = ClockReading::now();
    let near_expiry = now.wall + EXPIRY_MARGIN / 2;
    let (url, requests) = server(vec![
        (200, sts_reply("expired-key-canary", "2000-01-01T00:00:00Z")),
        (200, sts_reply("unrepresentable-key-canary", "+100000-01-01T00:00:00Z")),
        (403, "reply-body-canary".into()),
        (200, "malformed-reply-canary".into()),
        (200, sts_reply("near-expiry-key", &timestamp(near_expiry))),
        (200, sts_reply("current-key", &expiration())),
    ]);
    let mut provider =
        provider(&[("AWS_ROLE_ARN", ROLE_ARN), ("AWS_WEB_IDENTITY_TOKEN_FILE", path.to_str().unwrap())], Some(url));
    inject_clock(&mut provider, now);
    for expected in [
        t!("engine.aws.web_identity_credentials_invalid"),
        t!("engine.aws.web_identity_credentials_invalid"),
        t!("engine.aws.web_identity_unavailable"),
        t!("engine.aws.web_identity_credentials_invalid"),
    ] {
        assert_error(provider.access_keys().await.err().unwrap(), &expected);
        assert!(provider.cache.lock().await.is_none());
    }
    let short_lived = expect_keys(provider.access_keys().await);
    assert_key(&short_lived, "near-expiry-key", "temporary-secret", Some("temporary-session"));
    assert_eq!(short_lived.expires_at, Some(near_expiry));
    assert!(provider.cache.lock().await.is_none());
    assert_key(
        &expect_keys(provider.access_keys().await),
        "current-key",
        "temporary-secret",
        Some("temporary-session"),
    );
    assert_eq!(requests.join().unwrap().len(), 6);
}

#[tokio::test]
async fn silent_metadata_peer_times_out_before_any_role_request() {
    let (url, listener) = listen();
    let (finished, wait) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let request = capture_request(&mut socket);
        // Keep the connection alive without replying until the client returns or the fixture deadline elapses.
        let _ = wait.recv_timeout(REQUEST_LIMIT);
        request
    });
    let provider = provider(&[], Some(url));
    let start = Instant::now();
    let result = tokio::time::timeout(REQUEST_LIMIT, provider.access_keys()).await;
    finished.send(()).unwrap();
    assert_error(result.unwrap().err().unwrap(), &t!("engine.aws.metadata_unavailable"));
    assert!(start.elapsed() < REQUEST_LIMIT);
    assert!(server.join().unwrap().expose_secret().starts_with(b"PUT /latest/api/token HTTP/1.1\r\n"));
}

#[tokio::test]
async fn cancelling_the_caller_does_not_duplicate_a_started_refresh() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("token");
    std::fs::write(&path, "projected-token").unwrap();
    let (url, listener) = listen();
    let (started, request_started) = tokio::sync::oneshot::channel();
    let (finish, ready_to_reply) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let _request = capture_request(&mut socket);
        started.send(()).unwrap();
        ready_to_reply.recv_timeout(REQUEST_LIMIT).unwrap();
        let body = sts_reply("refreshed-key", &expiration());
        write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    });
    let provider = Arc::new(provider(
        &[("AWS_ROLE_ARN", ROLE_ARN), ("AWS_WEB_IDENTITY_TOKEN_FILE", path.to_str().unwrap())],
        Some(url),
    ));
    let caller = tokio::spawn({
        let provider = provider.clone();
        async move { provider.access_keys().await }
    });
    tokio::time::timeout(REQUEST_LIMIT, request_started).await.unwrap().unwrap();
    caller.abort();
    assert!(caller.await.err().unwrap().is_cancelled());
    assert!(provider.cache.try_lock().is_err(), "the worker still owns the refresh lock");
    finish.send(()).unwrap();
    let keys = expect_keys(tokio::time::timeout(REQUEST_LIMIT, provider.access_keys()).await.unwrap());
    assert_key(&keys, "refreshed-key", "temporary-secret", Some("temporary-session"));
    server.join().unwrap();
}

#[test]
fn sts_region_resolves_only_to_aws_partition_endpoints() {
    let origin = |region: &str, role| sts_origin(Some(region.into()), role);
    assert_eq!(origin("eu-west-1", ROLE_ARN).as_deref(), Some("https://sts.eu-west-1.amazonaws.com"));
    assert_eq!(
        origin("cn-north-1", "arn:aws-cn:iam::123456789012:role/test").as_deref(),
        Some("https://sts.cn-north-1.amazonaws.com.cn")
    );
    assert!(origin("eu-west-1.evil.example", ROLE_ARN).is_none());
    assert!(origin("cn-north-1", ROLE_ARN).is_none());
}
