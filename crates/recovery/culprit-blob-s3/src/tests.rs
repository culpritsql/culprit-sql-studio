use super::{Endpoint, MAX_PARALLEL_REQUESTS, S3Config, S3Transport, signing};
use async_trait::async_trait;
use culprit_auth::{AccessKeyCredential, AccessKeyProvider};
use culprit_evidence::delivery::object_store::transport::{
    ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
};
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::{Error, ErrorCode, Result, error_detail::DeliveryProblem};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncReadExt;

fn server(response: Vec<u8>) -> (u16, std::thread::JoinHandle<String>) {
    use std::io::Write;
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
fn transport_at(port: u16) -> S3Transport {
    S3Transport::new(config(Some(format!("http://127.0.0.1:{port}"))), Arc::new(Keys)).unwrap()
}

pub(super) struct Keys;
#[async_trait]
impl AccessKeyProvider for Keys {
    async fn access_keys(&self) -> Result<AccessKeyCredential> {
        Ok(AccessKeyCredential {
            key_id: "fixture-access-key".into(),
            secret_key: "fixture-secret-key".into(),
            session_token: None,
            expires_at: None,
        })
    }
}
struct SignedOut;
#[async_trait]
impl AccessKeyProvider for SignedOut {
    async fn access_keys(&self) -> Result<AccessKeyCredential> {
        Err(Error::new(ErrorCode::AuthFailed, "no token"))
    }
}
#[tokio::test]
async fn a_failed_sign_in_is_an_outage_that_names_its_reason_for_reads_and_writes() {
    let transport = S3Transport::new(config(None), Arc::new(SignedOut)).unwrap();
    let read = transport.get("state.json").await.err().unwrap();
    let written = transport.put("state.json", b"{}".to_vec(), WriteCondition::Absent).await.err().unwrap();
    for error in [read, written] {
        assert_eq!((SignIn::of(&error), error.message.as_str()), (Some(SignIn::Archive), "no token"));
        assert_eq!(error.detail, DeliveryProblem::ArchiveSignIn.error().detail);
    }
}
fn config(endpoint: Option<String>) -> S3Config {
    S3Config {
        bucket: "culprit-recovery".into(),
        region: "us-east-1".into(),
        prefix: "pipeline/shard".into(),
        endpoint,
        expected_owner: Some("123456789012".into()),
    }
}
#[test]
fn endpoint_policy_refuses_remote_plaintext_credentials_paths_and_ambiguous_namespaces() {
    assert!(S3Transport::new(config(None), Arc::new(Keys)).is_ok());
    for endpoint in [
        "http://s3.example.com",
        "https://user:secret@s3.example.com",
        "https://s3.example.com/path",
        "https://s3.example.com/?sig=secret",
        "https://s3.example.com/#fragment",
    ] {
        assert!(S3Transport::new(config(Some(endpoint.into())), Arc::new(Keys)).is_err(), "{endpoint}");
    }
    let endpoint = config(None).endpoint().unwrap();
    for key in ["../outside", "x/../y", "/absolute", "x?secret", "x%2fy", "x//y", "x\\y"] {
        assert!(endpoint.path(key).is_err());
    }
    assert_eq!(endpoint.origin, "https://culprit-recovery.s3.us-east-1.amazonaws.com");
    assert_eq!(endpoint.path("payloads/hash.ndjson").unwrap(), "/pipeline/shard/payloads/hash.ndjson");
}

#[tokio::test]
async fn signature_matches_the_published_aws_get_object_vector() {
    // https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html
    let endpoint = Endpoint {
        origin: "https://examplebucket.s3.amazonaws.com".into(),
        host: "examplebucket.s3.amazonaws.com".into(),
        prefix: String::new(),
        region: "us-east-1".into(),
        expected_owner: None,
    };
    let credentials = AccessKeyCredential {
        key_id: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
        expires_at: None,
    };
    let date = "2013-05-24T00:00:00Z".parse::<chrono::DateTime<chrono::Utc>>().unwrap();
    let signed = signing::sign(
        "GET",
        "/test.txt",
        &endpoint,
        &credentials,
        &signing::sha256(b""),
        Some(("range", "bytes=0-9")),
        date,
    )
    .unwrap();
    assert!(
        signed.headers["authorization"]
            .expose_secret()
            .ends_with("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
    );
}

#[tokio::test]
async fn native_write_results_preserve_preconditions_and_never_hide_ambiguous_outcomes() {
    for status in [200, 412, 409, 403, 500, 302] {
        let (port, server) = server(
            format!(
                "HTTP/1.1 {status} Result\r\nETag: \"new\"\r\nContent-Length: 17\r\nConnection: close\r\n\r\nprivate-error-msg"
            )
            .into_bytes(),
        );
        let result = transport_at(port).put("state.json", b"{}".to_vec(), WriteCondition::Matches("\"old\"")).await;
        match status {
            200 => assert!(matches!(result, Ok(ObjectWrite::Written(Some(etag))) if etag == "\"new\"")),
            412 => assert!(matches!(result, Ok(ObjectWrite::ConditionNotMet))),
            _ => assert!(!format!("{:?}", result.err().unwrap()).contains("private-error-msg")),
        }
        let request = server.join().unwrap().to_ascii_lowercase();
        assert!(request.contains("if-match: \"old\""));
        assert!(request.contains("signedheaders=host;if-match;"));
        assert!(
            request.contains("x-amz-content-sha256: 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
        );
    }
}

#[tokio::test]
async fn native_reads_reject_partial_redirected_encoded_and_truncated_responses() {
    for headers in [
        "206 Partial Content\r\nContent-Length: 0",
        "302 Found\r\nContent-Length: 0",
        "200 OK\r\nContent-Length: 0\r\nContent-Encoding: gzip",
        "200 OK\r\nContent-Length: 0\r\nContent-Range: bytes 0-0/1",
    ] {
        let (port, server) =
            server(format!("HTTP/1.1 {headers}\r\nETag: \"one\"\r\nConnection: close\r\n\r\n").into_bytes());
        assert!(transport_at(port).get("payload").await.is_err());
        server.join().unwrap();
    }
    let (port, server) =
        server(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nETag: \"one\"\r\nConnection: close\r\n\r\nshort".to_vec());
    let mut object = transport_at(port).get("payload").await.unwrap().unwrap();
    assert!(object.body.read_to_end(&mut vec![]).await.is_err());
    server.join().unwrap();
}

#[tokio::test]
async fn cancelled_upload_keeps_its_native_worker_and_open_file_owned_until_completion() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let request = crate::http_fixture::request(&mut socket).unwrap();
        accepted.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        request
    });
    let transport = Arc::new(transport_at(port));
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"owned-native-payload").unwrap();
    let path = file.path().to_path_buf();
    let upload = {
        let transport = transport.clone();
        tokio::spawn(async move { transport.put_file("payload", &path, 20).await })
    };
    ready.await.unwrap();
    upload.abort();
    assert!(upload.await.is_err_and(|error| error.is_cancelled()));
    drop(file);
    assert_eq!(transport.requests.available_permits(), MAX_PARALLEL_REQUESTS - 1);
    assert!(!transport.native_reads_settled());
    release.send(()).unwrap();
    let permit =
        tokio::time::timeout(Duration::from_secs(5), transport.requests.acquire_many(MAX_PARALLEL_REQUESTS as u32))
            .await
            .unwrap()
            .unwrap();
    drop(permit);
    assert!(transport.native_reads_settled());
    assert!(server.join().unwrap().ends_with(b"owned-native-payload"));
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
            let transport = transport_at(port);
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
        let error = transport_at(port).get("state.json").await.err().expect(headers);
        assert_eq!(error.detail, DeliveryProblem::Transport.error().detail, "{headers}");
        task.join().unwrap();
    }
}

#[tokio::test]
async fn a_missing_bucket_is_an_outage_and_says_nothing_about_the_object() {
    for (code, missing_object) in [("NoSuchKey", true), ("NoSuchBucket", false)] {
        let body = format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>private</Message></Error>");
        let head = format!("HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let (port, task) = server((head + &body).into_bytes());
        match transport_at(port).get("state.json").await {
            Ok(object) => assert!(object.is_none() && missing_object, "{code}"),
            Err(error) => {
                let outage = culprit_model::ErrorDetail::Delivery(DeliveryProblem::Transport);
                assert!(error.detail == Some(outage) && !missing_object, "{code}");
            }
        }
        task.join().unwrap();
    }
}

#[tokio::test]
async fn verified_file_upload_rewinds_open_handle_and_uses_supplied_sha256_without_reopening_path() {
    use std::io::{Seek, SeekFrom};
    let payload = b"already-verified-s3-payload";
    let expected_sha = signing::sha256(payload);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("payload.ndjson");
    std::fs::write(&path, payload).unwrap();
    let mut handle = std::fs::File::open(&path).unwrap();
    handle.seek(SeekFrom::End(0)).unwrap();
    // Replace the pathname on disk so reopening `path` would upload the wrong bytes and wrong length.
    std::fs::write(&path, b"replaced-pathname-bytes").unwrap();

    let (port, server) =
        server(b"HTTP/1.1 200 OK\r\nETag: \"verified\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
    let transport = transport_at(port);
    let written =
        transport.put_verified_file("payloads/batch.ndjson", handle, &path, payload.len() as u64, &expected_sha).await;
    assert!(matches!(written, Ok(ObjectWrite::Written(Some(etag))) if etag == "\"verified\""));
    let request = server.join().unwrap();
    assert!(request.to_ascii_lowercase().contains(&format!("x-amz-content-sha256: {expected_sha}\r\n")));
    assert!(request.ends_with(std::str::from_utf8(payload).unwrap()));

    let bad_digest = std::fs::File::open(&path).unwrap();
    let rejected =
        transport.put_verified_file("payloads/bad.ndjson", bad_digest, &path, 23, "not-a-sha256").await.err().unwrap();
    assert_eq!(rejected.detail, DeliveryProblem::Integrity.error().detail);

    let wrong_len = std::fs::File::open(&path).unwrap();
    let rejected =
        transport.put_verified_file("payloads/short.ndjson", wrong_len, &path, 999, &expected_sha).await.err().unwrap();
    assert_eq!(rejected.detail, DeliveryProblem::Integrity.error().detail);
}
