use super::{ClickHouseClient, ClickHouseConfig, Credentials, QueryRequest, QueryTransport};
#[cfg(feature = "write")]
use super::{InsertData, Submission};
#[cfg(feature = "write")]
use crate::ingestion::{ClickHouseIngestor, IngestionTransport, WritePolicy};
use crate::response::Column;
use culprit_model::error_detail::DeliveryProblem;
use serde_json::json;
#[cfg(feature = "write")]
use std::sync::Arc;
use std::{collections::BTreeMap, io::Write, net::TcpListener};
fn config(endpoint: String) -> ClickHouseConfig {
    ClickHouseConfig { endpoint, database: "fixture".into() }
}
fn credentials() -> Credentials {
    Credentials::new("fixture-user".into(), "private-header-canary".into()).unwrap()
}
#[test]
fn configuration_is_canonical_and_cannot_hide_credentials_or_remote_plaintext() {
    for endpoint in [
        "http://warehouse.example:8123",
        "https://user:password@warehouse.example",
        "https://warehouse.example/path",
        "https://warehouse.example/?token=canary",
        "https://warehouse.example/#fragment",
        "https://warehouse.example:0",
        "https://warehouse.example:bad",
        "https://warehouse.example:65536",
        "https://warehouse.example:",
    ] {
        assert!(ClickHouseClient::new(config(endpoint.into()), credentials()).is_err(), "{endpoint}");
    }
    assert_eq!(
        config("https://WAREHOUSE.example:443/".into()).destination_id().unwrap(),
        config("https://warehouse.example".into()).destination_id().unwrap()
    );
    assert_ne!(
        config("https://one.example".into()).destination_id().unwrap(),
        config("https://two.example".into()).destination_id().unwrap()
    );
    assert!(Credentials::new("a\r\nx-secret: bad".into(), culprit_model::Secret::new(String::new())).is_err());
}

#[cfg(feature = "write")]
#[test]
fn writer_quorum_does_not_change_read_identity_and_invalid_quorums_are_refused() {
    let config = config("https://warehouse.example".into());
    let destination = config.destination_id().unwrap();
    for insert_quorum in [None, Some(1), Some(2), Some(128)] {
        let ingestion = ClickHouseIngestor::new(config.clone(), credentials(), WritePolicy { insert_quorum }).unwrap();
        assert_eq!(ingestion.query_transport().destination(), destination);
    }
    for insert_quorum in [Some(0), Some(129)] {
        assert!(ClickHouseIngestor::new(config.clone(), credentials(), WritePolicy { insert_quorum }).is_err());
    }
}

#[test]
fn read_configuration_rejects_writer_policy_fields() {
    let mut mixed = serde_json::to_value(config("https://warehouse.example".into())).unwrap();
    mixed["insert_quorum"] = json!(2);
    assert!(serde_json::from_value::<ClickHouseConfig>(mixed).is_err());
}

#[cfg(feature = "write")]
#[test]
fn writer_composition_rejects_an_ingestor_bound_to_another_destination_before_io() {
    let query = Arc::new(ClickHouseClient::new(config("https://reader.example".into()), credentials()).unwrap());
    let ingestion = Arc::new(
        ClickHouseIngestor::new(config("https://different.example".into()), credentials(), WritePolicy::default())
            .unwrap(),
    );
    let error = crate::sink::ClickHouseStore::new(query, ingestion).err().unwrap();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
}

#[cfg(feature = "write")]
#[tokio::test]
async fn quorum_writer_keeps_insert_policy_and_sequential_verification_out_of_reader_configuration() {
    let body =
        serde_json::to_vec(&json!({"meta":[{"name":"Value","type":"String"}],"data":[["ok"]],"rows":1})).unwrap();
    let (endpoint, worker) = server(body, 200);
    let ingestion =
        ClickHouseIngestor::new(config(endpoint), credentials(), WritePolicy { insert_quorum: Some(2) }).unwrap();
    ingestion
        .query_transport()
        .query(QueryRequest {
            text: "SELECT 'ok' AS Value".into(),
            parameters: BTreeMap::new(),
            columns: vec![Column { name: "Value".into(), kind: "String".into() }],
            row_limit: 1,
            byte_limit: 1024,
        })
        .await
        .unwrap();
    let request = String::from_utf8(worker.join().unwrap()).unwrap();
    assert!(request.contains("select_sequential_consistency=1"));
    assert!(!request.contains("insert_quorum="));
    let (endpoint, worker) = server(vec![], 200);
    let ingestion =
        ClickHouseIngestor::new(config(endpoint), credentials(), WritePolicy { insert_quorum: Some(2) }).unwrap();
    ingestion.insert("Fixture", InsertData::Control(b"{}\n".to_vec())).await.unwrap();
    let request = String::from_utf8(worker.join().unwrap()).unwrap();
    assert!(request.contains("insert_quorum=2"));
    assert!(request.contains("insert_quorum_timeout=30000"));
    assert!(request.contains("insert_quorum_parallel=0"));
}
const RESPONSE_HEADER_MARKER: &str = "clickhouse-header-canary";

fn server(body: Vec<u8>, status: u16) -> (String, std::thread::JoinHandle<Vec<u8>>) {
    server_answering(status, body, |_| String::new())
}

/// `headers` writes any further header lines, given the request.
fn server_answering(
    status: u16,
    body: Vec<u8>,
    headers: impl FnOnce(&str) -> String + Send + 'static,
) -> (String, std::thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let bytes = crate::http_fixture::request(&mut socket).unwrap();
        let headers = headers(&String::from_utf8_lossy(&bytes));
        write!(
            socket,
            "HTTP/1.1 {status} OK\r\nRetry-After: 23\r\nX-Failure-Fixture: {RESPONSE_HEADER_MARKER}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        socket.write_all(&body).unwrap();
        bytes
    });
    (format!("http://{address}"), worker)
}
#[tokio::test]
async fn queries_are_bounded_readonly_and_values_and_credentials_stay_out_of_sql() {
    let body =
        serde_json::to_vec(&json!({"meta":[{"name":"Value","type":"String"}],"data":[["ok"]],"rows":1})).unwrap();
    let response_bytes = body.len();
    let (endpoint, worker) = server(body, 200);
    let client = ClickHouseClient::new(config(endpoint), credentials()).unwrap();
    let response = client
        .query(QueryRequest {
            text: "SELECT {value:String} AS Value".into(),
            parameters: BTreeMap::from([("value".into(), "quote'\t\\canary".into())]),
            columns: vec![Column { name: "Value".into(), kind: "String".into() }],
            row_limit: 1,
            byte_limit: 1024,
        })
        .await
        .unwrap();
    assert_eq!(response.rows, vec![vec![json!("ok")]]);
    assert_eq!(response.response_bytes, response_bytes);
    let request = String::from_utf8(worker.join().unwrap()).unwrap();
    let (headers, sql) = request.split_once("\r\n\r\n").unwrap();
    assert!(headers.contains("readonly=1"));
    assert!(headers.contains("max_result_rows=10001"));
    assert!(headers.contains("max_result_bytes=1024"));
    assert!(headers.contains("cancel_http_readonly_queries_on_client_close=1"));
    assert!(headers.to_ascii_lowercase().contains("x-clickhouse-key: private-header-canary"));
    assert!(sql.starts_with("/* culprit */ SELECT"));
    assert!(!sql.contains("canary"));
}
#[cfg(feature = "write")]
#[tokio::test]
async fn write_acks_are_hints_and_late_errors_are_ambiguous_without_leaking_bodies() {
    for (status, reply, accepted) in [
        (200, b"".to_vec(), true),
        (200, b"Code: private-header-canary".to_vec(), false),
        (500, b"private-header-canary".to_vec(), false),
    ] {
        let (endpoint, worker) = server(reply, status);
        let ingestion = ClickHouseIngestor::new(config(endpoint), credentials(), WritePolicy::default()).unwrap();
        let submission = ingestion.insert("Fixture", InsertData::Control(b"{}\n".to_vec())).await.unwrap();
        assert_eq!(matches!(submission, Submission::Accepted), accepted);
        assert!(accepted || matches!(submission, Submission::Unknown));
        let request = String::from_utf8(worker.join().unwrap()).unwrap();
        assert!(request.contains("async_insert=0"));
    }
}

/// The answers below were recorded from ClickHouse 23.8, 26.8 and 26.11.
#[cfg(feature = "write")]
async fn refusal(
    status: u16,
    code: &str,
    query: Option<&'static str>,
    summary: &str,
) -> culprit_model::Result<Submission> {
    let headers = format!("X-ClickHouse-Exception-Code: {code}\r\n{summary}");
    let (endpoint, worker) = server_answering(status, b"Code: private-header-canary".to_vec(), move |request| {
        let sent = request.split("query_id=").nth(1).unwrap().split(['&', ' ']).next().unwrap();
        let answered = query.map(|other| if other.is_empty() { sent } else { other });
        answered.map(|id| format!("X-ClickHouse-Query-Id: {id}\r\n")).unwrap_or_default() + &headers
    });
    let ingestion = ClickHouseIngestor::new(config(endpoint), credentials(), WritePolicy::default()).unwrap();
    let submission = ingestion.insert("Fixture", InsertData::Control(b"{}\n".to_vec())).await;
    worker.join().unwrap();
    submission
}

#[cfg(feature = "write")]
const NOTHING_WRITTEN: &str = "X-ClickHouse-Summary: {\"read_rows\":\"0\",\"read_bytes\":\"0\",\"written_rows\":\"0\",\"written_bytes\":\"0\"}\r\n";

#[cfg(feature = "write")]
#[tokio::test]
async fn a_write_that_never_began_is_an_error_with_its_reason() {
    use culprit_model::error::{DatabaseCode, DatabaseFailure, FailureClass};

    for (status, code, query, kind) in [
        (403, 516, None, DatabaseFailure::Permission),
        (403, 497, Some(""), DatabaseFailure::Permission),
        (404, 60, Some(""), DatabaseFailure::MissingObject),
        (404, 16, Some(""), DatabaseFailure::MissingObject),
        (404, 115, Some(""), DatabaseFailure::Other),
        (400, 117, Some(""), DatabaseFailure::Other),
    ] {
        let is_sign_in = kind == DatabaseFailure::Permission;
        let error = refusal(status, &code.to_string(), query, NOTHING_WRITTEN).await.expect_err("nothing was written");
        // Both are retried with a growing wait, so a grant or a table that is added later is enough to go on.
        assert_eq!(error.detail, refused_or_silent(is_sign_in), "{code}");
        assert_eq!(
            error.diagnostic().unwrap().class,
            Some(FailureClass::Database { kind, code: Some(DatabaseCode::Number(code)) })
        );
        assert!(!format!("{error:?}{}", serde_json::to_string(&error).unwrap()).contains("canary"));
    }
}

#[cfg(feature = "write")]
#[tokio::test]
async fn a_refusal_that_may_have_written_rows_stays_unknown() {
    const SOME_WRITTEN: &str = "X-ClickHouse-Summary: {\"read_rows\":\"1000\",\"read_bytes\":\"9\",\"written_rows\":\"1000\",\"written_bytes\":\"9\"}\r\n";
    for (case, status, code, query, summary) in [
        ("rows had landed before the bad one", 400, "27", Some(""), SOME_WRITTEN),
        ("the rows are in the table, a view failed", 404, "60", Some(""), SOME_WRITTEN),
        (
            "rows were read and none counted as written",
            400,
            "27",
            Some(""),
            "X-ClickHouse-Summary: {\"read_rows\":\"5\",\"written_rows\":\"0\"}\r\n",
        ),
        ("no counters", 403, "516", None, ""),
        (
            "counters that aren't numbers",
            403,
            "497",
            None,
            "X-ClickHouse-Summary: {\"read_rows\":\"\",\"written_rows\":null}\r\n",
        ),
        ("not ClickHouse's answer", 403, "", None, NOTHING_WRITTEN),
        ("another query's answer", 403, "497", Some("culprit-other"), NOTHING_WRITTEN),
        ("the server itself doesn't know", 500, "319", Some(""), NOTHING_WRITTEN),
    ] {
        let submission = refusal(status, code, query, summary).await;
        assert!(matches!(submission, Ok(Submission::Unknown)), "{case}: {submission:?}");
    }
}

#[tokio::test]
async fn read_errors_do_not_expose_native_response_bodies() {
    let (endpoint, worker) = server(b"{\"private-header-canary\":true}".to_vec(), 200);
    let client = ClickHouseClient::new(config(endpoint), credentials()).unwrap();
    let error = client
        .query(QueryRequest {
            text: "SELECT 1".into(),
            parameters: BTreeMap::new(),
            columns: vec![Column { name: "n".into(), kind: "UInt8".into() }],
            row_limit: 1,
            byte_limit: crate::response::MAX_RESPONSE_BYTES,
        })
        .await
        .err()
        .unwrap();
    assert!(!serde_json::to_string(&error).unwrap().contains("private-header-canary"));
    worker.join().unwrap();
}

#[tokio::test]
async fn query_wire_reads_obey_the_smaller_request_limit() {
    let body = serde_json::to_vec(&json!({"meta":[{"name":"Value","type":"String"}],
        "data":[["x".repeat(4096)]],"rows":1}))
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let request = crate::http_fixture::request(&mut socket).unwrap();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        response.extend(body);
        // Closing an oversized response early is expected; the server must not require the client to drain it.
        let _ = socket.write_all(&response);
        request
    });
    let client = ClickHouseClient::new(config(endpoint), credentials()).unwrap();
    let result = client
        .query(QueryRequest {
            text: "SELECT 'value' AS Value".into(),
            parameters: BTreeMap::new(),
            columns: vec![Column { name: "Value".into(), kind: "String".into() }],
            row_limit: 1,
            byte_limit: 1024,
        })
        .await;
    assert!(result.is_err());
    let request = String::from_utf8(worker.join().unwrap()).unwrap();
    assert!(request.contains("max_result_bytes=1024"));
}

fn refused_or_silent(is_sign_in: bool) -> Option<culprit_model::ErrorDetail> {
    let problem = if is_sign_in { DeliveryProblem::WarehouseSignIn } else { DeliveryProblem::Transport };
    Some(culprit_model::ErrorDetail::Delivery(problem))
}

#[tokio::test]
async fn rejected_queries_preserve_the_http_class_without_the_body() {
    use culprit_model::error::{FailureClass, HttpFailure};
    const REQUEST_MARKER: &str = "clickhouse-query-canary";
    const BODY_MARKER: &str = "clickhouse-body-canary";

    for (status, failure) in [
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (429, HttpFailure::Throttled { retry_after_seconds: Some(23) }),
        (503, HttpFailure::Server),
    ] {
        let (endpoint, worker) = server(format!("{{{BODY_MARKER}").into_bytes(), status);
        let client = ClickHouseClient::new(config(endpoint), credentials()).unwrap();
        let error = client
            .query(QueryRequest {
                text: "SELECT {marker:String} AS n".into(),
                parameters: BTreeMap::from([("marker".into(), REQUEST_MARKER.into())]),
                columns: vec![Column { name: "n".into(), kind: "String".into() }],
                row_limit: 1,
                byte_limit: 1024,
            })
            .await
            .err()
            .unwrap();
        assert_eq!(error.detail, refused_or_silent(failure == HttpFailure::Authentication), "{status}");
        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
        let whole_error = format!("{error:?}");
        for marker in [REQUEST_MARKER, RESPONSE_HEADER_MARKER, BODY_MARKER] {
            assert!(!whole_error.contains(marker), "remote data entered the ClickHouse error");
        }
        let request = String::from_utf8(worker.join().unwrap()).unwrap();
        assert!(request.lines().next().unwrap().contains(&format!("param_marker={REQUEST_MARKER}")));
    }
}
