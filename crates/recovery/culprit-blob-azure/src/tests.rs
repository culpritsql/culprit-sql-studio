use super::{AzureBlobConfig, MAX_RANGE_BYTES, fixture_transport, reader};
use culprit_evidence::delivery::object_store::{
    bridge::DOWNLOAD_CHUNK_BYTES,
    transport::{ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition},
};
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::error_detail::DeliveryProblem;
use std::{
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{Semaphore, mpsc},
};

fn typed(error: culprit_model::Error) -> DeliveryProblem {
    let Some(culprit_model::ErrorDetail::Delivery(problem)) = error.detail else { panic!("typed delivery failure") };
    problem
}
fn server(response: Vec<u8>) -> (u16, std::thread::JoinHandle<String>) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let request = crate::http_fixture::request(&mut socket).unwrap();
        socket.write_all(&response).unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });
    (port, task)
}

#[test]
fn production_endpoint_cannot_redirect_credentials_to_an_arbitrary_host_or_path() {
    let config = AzureBlobConfig {
        account: "myaccount".into(),
        container: "private-recovery".into(),
        prefix: "pipeline/shard-0".into(),
    };
    let endpoint = config.endpoint().unwrap();
    assert_eq!(endpoint.origin, "https://myaccount.blob.core.windows.net");
    assert_eq!(endpoint.path("manifests/abc.json").unwrap(), "/private-recovery/pipeline/shard-0/manifests/abc.json");
    for account in ["x", "account.example.com", "a@evil", "CAPITAL", "account/other"] {
        let mut value = config.clone();
        value.account = account.into();
        assert!(value.endpoint().is_err());
    }
    for key in ["", "../outside", "dir/../outside", "dir//name", "/absolute", "x?sig=secret", "x%2fy", "x#y", "x\\y"] {
        assert!(endpoint.path(key).is_err(), "{key}");
    }
    for container in ["ab", "-prefix", "suffix-", "two--dashes", "x/y"] {
        let mut value = config.clone();
        value.container = container.into();
        assert!(value.endpoint().is_err());
    }
}

struct SignedOut;
#[async_trait::async_trait]
impl culprit_auth::BearerTokenProvider for SignedOut {
    async fn bearer_token(&self, _: &str) -> culprit_model::Result<culprit_model::Secret> {
        Err(culprit_model::Error::new(culprit_model::ErrorCode::AuthFailed, "no token"))
    }
}
#[tokio::test]
async fn a_failed_sign_in_is_an_outage_that_names_its_reason_for_reads_and_writes() {
    let config =
        AzureBlobConfig { account: "myaccount".into(), container: "private-recovery".into(), prefix: "one".into() };
    let transport = super::AzureBlobTransport::new(config, Arc::new(SignedOut)).unwrap();
    let read = transport.get("state.json").await.err().unwrap();
    let written = transport.put("state.json", b"{}".to_vec(), WriteCondition::Absent).await.err().unwrap();
    for error in [read, written] {
        assert_eq!((SignIn::of(&error), error.message.as_str()), (Some(SignIn::Archive), "no token"));
        assert_eq!(typed(error), DeliveryProblem::ArchiveSignIn);
    }
}

#[tokio::test]
async fn download_streams_exact_bytes_and_pins_the_recovery_namespace() {
    let (port, task) =
        server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"one\"\r\nConnection: close\r\n\r\nhello".to_vec());
    let transport = fixture_transport(port, "/culprittest/recovery/pipeline");
    let mut object = transport.get("payloads/test.ndjson").await.unwrap().unwrap();
    assert_eq!(object.bytes, 5);
    assert_eq!(object.etag, "\"one\"");
    let mut bytes = Vec::new();
    object.body.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"hello");
    let request = task.join().unwrap();
    assert!(request.starts_with("GET /culprittest/recovery/pipeline/payloads/test.ndjson HTTP/1.1\r\n"));
    assert!(request.to_ascii_lowercase().contains("accept-encoding: identity"));
}

#[tokio::test]
async fn missing_truncated_partial_redirected_and_oversized_downloads_are_distinct() {
    let (port, task) = server(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
    assert!(fixture_transport(port, "/test").get("missing").await.unwrap().is_none());
    task.join().unwrap();
    let (port, task) =
        server(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nETag: \"one\"\r\nConnection: close\r\n\r\nshort".to_vec());
    let mut value = fixture_transport(port, "/test").get("short").await.unwrap().unwrap();
    assert!(value.body.read_to_end(&mut vec![]).await.is_err());
    task.join().unwrap();
    for response in [
        "HTTP/1.1 206 Partial Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_owned(),
        "HTTP/1.1 200 OK\r\nETag: \"one\"\r\nContent-Length: 1073741825\r\nConnection: close\r\n\r\n".to_owned(),
        "HTTP/1.1 200 OK\r\nETag: \"one\"\r\nContent-Length: 0\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"
            .to_owned(),
    ] {
        let (port, task) = server(response.into_bytes());
        assert!(fixture_transport(port, "/test").get("bad").await.is_err());
        task.join().unwrap();
    }
}

#[tokio::test]
async fn lost_worker_or_late_read_error_cannot_appear_as_successful_eof() {
    let (sender, receiver) = mpsc::channel(2);
    sender.send(Ok(b"all bytes".to_vec())).await.unwrap();
    drop(sender);
    let mut reader = reader::DownloadReader::new(receiver);
    assert!(reader.read_to_end(&mut vec![]).await.is_err());
    struct LateError(bool);
    impl Read for LateError {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            if self.0 {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            self.0 = true;
            bytes[..4].copy_from_slice(b"full");
            Ok(4)
        }
    }
    let (sender, receiver) = mpsc::channel(2);
    let task = tokio::task::spawn_blocking(move || reader::stream(LateError(false), 4, sender));
    let mut reader = reader::DownloadReader::new(receiver);
    let mut bytes = Vec::new();
    assert!(reader.read_to_end(&mut bytes).await.is_err());
    assert_eq!(bytes, b"full");
    task.await.unwrap();
}

#[tokio::test]
async fn dropping_a_download_releases_the_blocked_worker_and_its_admission_permit() {
    let requests = Arc::new(Semaphore::new(1));
    let permit = requests.clone().acquire_owned().await.unwrap();
    let (sender, receiver) = mpsc::channel(2);
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        reader::stream(std::io::repeat(b'x'), MAX_RANGE_BYTES, sender);
    });
    let mut reader = reader::DownloadReader::new(receiver);
    let mut bytes = vec![0; DOWNLOAD_CHUNK_BYTES];
    reader.read_exact(&mut bytes).await.unwrap();
    assert_eq!(requests.available_permits(), 0);
    drop(reader);
    tokio::time::timeout(Duration::from_secs(2), worker).await.unwrap().unwrap();
    assert_eq!(requests.available_permits(), 1);
}

#[tokio::test]
async fn conditional_writes_do_not_turn_ambiguous_failures_into_acknowledgements() {
    for (status, condition, expected_header) in [
        (201, WriteCondition::Absent, "if-none-match: *"),
        (412, WriteCondition::Matches("\"old\""), "if-match: \"old\""),
    ] {
        let (port, task) =
            server(format!("HTTP/1.1 {status} Test\r\nETag: \"new\"\r\nx-ms-error-code: ConditionNotMet\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes());
        let reply = fixture_transport(port, "/test").put("recovery.json", b"{}".to_vec(), condition).await.unwrap();
        assert_eq!(matches!(reply, ObjectWrite::Written(Some(etag)) if etag == "\"new\""), status == 201);
        assert!(task.join().unwrap().to_ascii_lowercase().contains(expected_header));
    }
    let (port, task) =
        server(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret".to_vec());
    let error =
        fixture_transport(port, "/test").put("recovery.json", vec![], WriteCondition::Absent).await.err().unwrap();
    assert_eq!(typed(error.clone()), DeliveryProblem::Transport);
    assert!(!format!("{error:?}").contains("secret"));
    task.join().unwrap();
    for (code, conflict) in [("BlobAlreadyExists", true), ("LeaseIdMissing", false)] {
        let response = format!(
            "HTTP/1.1 409 Conflict\r\nx-ms-error-code: {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (port, task) = server(response.into_bytes());
        let result = fixture_transport(port, "/test").put("payload", vec![], WriteCondition::Absent).await;
        assert_eq!(matches!(result, Ok(ObjectWrite::ConditionNotMet)), conflict);
        task.join().unwrap();
    }
}

#[tokio::test]
async fn read_and_write_rejections_keep_http_class_without_response_data() {
    use culprit_model::error::{FailureClass, HttpFailure};

    for (status, failure) in [
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (429, HttpFailure::Throttled { retry_after_seconds: Some(23) }),
        (503, HttpFailure::Server),
    ] {
        for write in [false, true] {
            let (port, worker) = server(
                format!("HTTP/1.1 {status} Rejected\r\nRetry-After: 23\r\nContent-Length: 12\r\nConnection: close\r\n\r\nprivate-body")
                    .into_bytes(),
            );
            let transport = fixture_transport(port, "/test");
            let error = if write {
                transport.put("state.json", vec![], WriteCondition::Absent).await.err().unwrap()
            } else {
                transport.get("state.json").await.err().unwrap()
            };
            let refused = failure == HttpFailure::Authentication;
            let problem = if refused { DeliveryProblem::ArchiveSignIn } else { DeliveryProblem::Transport };
            assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(problem)), "{status}");
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
            let rendered = format!("{error:?}");
            assert!(!rendered.contains("private-body") && !rendered.contains("127.0.0.1"));
            worker.join().unwrap();
        }
    }
}

/// A proxy can answer 200 without the headers that every answer of the archive has. Nothing is known about the object then.
#[tokio::test]
async fn an_answer_without_an_etag_or_a_length_is_an_outage_and_says_nothing_about_the_object() {
    for headers in ["Content-Length: 2", "ETag: \"one\""] {
        let (port, task) =
            server(format!("HTTP/1.1 200 OK\r\n{headers}\r\nConnection: close\r\n\r\n{{}}").into_bytes());
        let error = fixture_transport(port, "/test").get("state.json").await.err().expect(headers);
        assert_eq!(error.detail, DeliveryProblem::Transport.error().detail, "{headers}");
        task.join().unwrap();
    }
}

#[tokio::test]
async fn a_missing_container_is_an_outage_and_says_nothing_about_the_object() {
    for (code, missing_object) in [("BlobNotFound", true), ("ContainerNotFound", false)] {
        let answer = format!(
            "HTTP/1.1 404 Not Found\r\nx-ms-error-code: {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (port, task) = server(answer.into_bytes());
        match fixture_transport(port, "/test").get("missing").await {
            Ok(object) => assert!(object.is_none() && missing_object, "{code}"),
            Err(error) => assert!(typed(error) == DeliveryProblem::Transport && !missing_object, "{code}"),
        }
        task.join().unwrap();
    }
}

#[tokio::test]
async fn verified_file_upload_rewinds_open_handle_without_reopening_path() {
    use std::io::{Seek, SeekFrom};
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let payload = b"already-verified-azure-blob";
    let sha = culprit_evidence::adapter_registration::sha256_digest(payload);
    let dir = std::env::temp_dir().join(format!(
        "culprit-blob-azure-verified-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let temp = TempDir(dir);
    let path = temp.0.join("payload.ndjson");
    std::fs::write(&path, payload).unwrap();
    let mut handle = std::fs::File::open(&path).unwrap();
    handle.seek(SeekFrom::End(0)).unwrap();
    std::fs::write(&path, b"replaced").unwrap();

    let (port, task) = server(
        b"HTTP/1.1 201 Created\r\nETag: \"verified\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    let transport = fixture_transport(port, "/test");
    let reply = transport
        .put_verified_file("payloads/batch.ndjson", handle, &path, payload.len() as u64, sha.as_str())
        .await
        .unwrap();
    assert!(matches!(reply, ObjectWrite::Written(Some(etag)) if etag == "\"verified\""));
    let request = task.join().unwrap();
    assert!(request.ends_with(std::str::from_utf8(payload).unwrap()));

    let bad = std::fs::File::open(&path).unwrap();
    assert_eq!(
        typed(transport.put_verified_file("payloads/bad", bad, &path, 8, "bad-digest").await.err().unwrap()),
        DeliveryProblem::Integrity
    );
}
