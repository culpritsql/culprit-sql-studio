use super::{AdxConfig, MAX_QUERY_BYTES, MAX_REQUEST_BYTES, QueryRequest, http};
use crate::response::{self, Column};
use culprit_evidence::delivery::sign_in::SignIn;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write};

fn request() -> QueryRequest {
    QueryRequest {
        text: "declare query_parameters(batch:string); Receipts | where BatchId == batch | project RecordId".into(),
        parameters: BTreeMap::from([("batch".into(), json!("quoted \" value\nwith newline"))]),
        columns: vec![Column { column_name: "RecordId".into(), column_type: "string".into() }],
        row_limit: 1000,
        byte_limit: crate::response::MAX_RESPONSE_BYTES,
    }
}
#[test]
fn query_properties_keep_verification_strong_read_only_bounded_and_uncached() {
    let mut query = request();
    query.byte_limit = 4096;
    let bytes = query.encode("db \" name", "Culprit.Delivery;test").unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["db"], "db \" name");
    assert_eq!(body["csl"], query.text);
    let properties: Value = serde_json::from_str(body["properties"].as_str().unwrap()).unwrap();
    assert_eq!(properties["Parameters"]["batch"], query.parameters["batch"]);
    let options = &properties["Options"];
    assert_eq!(options["queryconsistency"], "strongconsistency");
    assert_eq!(options["query_results_cache_max_age"], "00:00:00");
    assert_eq!(options["request_readonly_hardline"], true);
    assert_eq!(options["request_callout_disabled"], true);
    assert_eq!(options["results_progressive_enabled"], false);
    assert_eq!(options["truncationmaxsize"], 4096);
    assert_eq!(options["servertimeout"], "00:00:30");
}
#[test]
fn metadata_does_not_turn_a_cluster_address_into_an_assumed_token_audience() {
    let origin = "https://cluster.westeurope.kusto.windows.net";
    let metadata = br#"{"AzureAD":{"KustoServiceResourceId":"https://kusto.kusto.windows.net"}}"#;
    assert_eq!(http::audience(origin, metadata).unwrap().resource(), "https://kusto.kusto.windows.net");
    for value in [
        json!({}),
        json!({"AzureAD":{"KustoServiceResourceId":"https://attacker.example"}}),
        json!({"AzureAD":{"KustoServiceResourceId":"https://other.kusto.windows.net"}}),
    ] {
        assert!(http::audience(origin, &serde_json::to_vec(&value).unwrap()).is_err());
    }
    assert!(http::audience(origin, &vec![b' '; 65 * 1024]).is_err());
}
#[test]
fn invalid_targets_and_unbounded_or_malformed_parameters_are_rejected_before_authentication() {
    for endpoint in [
        "http://cluster.kusto.windows.net",
        "https://x.kusto.windows.net@attacker.example",
        "https://x.kusto.windows.net/path",
    ] {
        assert!(AdxConfig { endpoint: endpoint.into(), database: "db".into() }.validated().is_err());
    }
    let mut query = request();
    query.row_limit = 0;
    assert!(query.encode("db", "id").is_err());
    for limit in [0, response::MAX_RESPONSE_BYTES + 1] {
        let mut query = request();
        query.byte_limit = limit;
        assert!(query.encode("db", "id").is_err());
    }
    let mut query = request();
    query.text = "x".repeat(MAX_QUERY_BYTES + 1);
    assert!(query.encode("db", "id").is_err());
    let mut query = request();
    query.parameters.insert("bad-name".into(), json!(1));
    assert!(query.encode("db", "id").is_err());
    let mut query = request();
    query.parameters.insert("object".into(), json!({"secret":"value"}));
    assert!(query.encode("db", "id").is_err());
    let mut query = request();
    query.parameters.insert("large".into(), json!("x".repeat(MAX_REQUEST_BYTES)));
    assert!(query.encode("db", "id").is_err());
}

#[test]
fn native_http_and_server_options_obey_the_smaller_query_response_limit() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let body = json!([
        {"FrameType":"DataSetHeader","Version":"v2.0","IsProgressive":false},
        {"FrameType":"DataTable","TableId":0,"TableKind":"PrimaryResult","Columns":[{"ColumnName":"RecordId","ColumnType":"string"}],"Rows":[["x".repeat(4096)]]},
        {"FrameType":"DataSetCompletion","HasErrors":false,"Cancelled":false}
    ]).to_string();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let request = crate::http_fixture::request(&mut socket).unwrap();
        let response =
            format!("HTTP/1.1 200 Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = socket.write_all(response.as_bytes());
        String::from_utf8(request).unwrap()
    });
    let mut request = request();
    request.byte_limit = 1024;
    assert!(
        http::query(
            &origin,
            false,
            &"synthetic-token".into(),
            "Culprit.Delivery;bounded",
            request.encode("db", "id").unwrap(),
            &request.columns,
            request.row_limit,
            request.byte_limit,
        )
        .is_err()
    );
    let sent = server.join().unwrap();
    let (_, body) = sent.split_once("\r\n\r\n").unwrap();
    let body: Value = serde_json::from_str(body).unwrap();
    let properties: Value = serde_json::from_str(body["properties"].as_str().unwrap()).unwrap();
    assert_eq!(properties["Options"]["truncationmaxsize"], 1024);
}
#[test]
fn query_http_checks_native_completion_and_never_exposes_service_error_bodies() {
    use culprit_model::error::{FailureClass, HttpFailure};
    const REQUEST_MARKER: &str = "adx-request-canary";
    const HEADER_MARKER: &str = "adx-header-canary";
    const BODY_MARKER: &str = "adx-body-canary";

    for (status, has_errors, success, failure) in [
        (200, false, true, None),
        (200, true, false, None),
        (401, false, false, Some(HttpFailure::Authentication)),
        (403, false, false, Some(HttpFailure::Authentication)),
        (429, false, false, Some(HttpFailure::Throttled { retry_after_seconds: Some(23) })),
        (503, false, false, Some(HttpFailure::Server)),
    ] {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}/{REQUEST_MARKER}", listener.local_addr().unwrap());
        let body = result_frames(has_errors, "native");
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let request = crate::http_fixture::request(&mut socket).unwrap();
            let body = if status == 200 { body } else { format!("{{{BODY_MARKER}") };
            write!(
                socket,
                "HTTP/1.1 {status} Test\r\nRetry-After: 23\r\nX-Failure-Fixture: {HEADER_MARKER}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            String::from_utf8(request).unwrap()
        });
        let request = request();
        let result = http::query(
            &origin,
            false,
            &"synthetic-token".into(),
            "Culprit.Delivery;test",
            request.encode("db", "id").unwrap(),
            &request.columns,
            request.row_limit,
            request.byte_limit,
        );
        assert_eq!(result.is_ok(), success);
        if let Err(error) = result {
            let whole_error = format!("{error:?}");
            for marker in [REQUEST_MARKER, HEADER_MARKER, BODY_MARKER] {
                assert!(!whole_error.contains(marker), "remote data entered the ADX error");
            }
            assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.class), failure.map(FailureClass::Http));
            let refused = failure == Some(HttpFailure::Authentication);
            assert_eq!(SignIn::of(&error), refused.then_some(SignIn::Warehouse), "{status}");
        }
        let sent = server.join().unwrap().to_ascii_lowercase();
        assert!(sent.starts_with(&format!("post /{REQUEST_MARKER}/v2/rest/query ")));
        assert!(sent.contains("x-ms-readonly: true"));
    }
}

fn result_frames(has_errors: bool, value: &str) -> String {
    json!([
        {"FrameType":"DataSetHeader","Version":"v2.0","IsProgressive":false},
        {"FrameType":"DataTable","TableId":0,"TableKind":"PrimaryResult","Columns":[{"ColumnName":"RecordId","ColumnType":"string"}],"Rows":[[value]]},
        {"FrameType":"DataSetCompletion","HasErrors":has_errors,"Cancelled":false}
    ]).to_string()
}

fn gzip(body: &str) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(body.as_bytes()).unwrap();
    encoder.finish().unwrap()
}

fn encoded_query(encoding: &'static str, body: Vec<u8>, limit: usize) -> culprit_model::Result<response::QueryTable> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let sent = crate::http_fixture::request(&mut socket).unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(header.as_bytes()).unwrap();
        let _ = socket.write_all(&body);
        String::from_utf8(sent).unwrap()
    });
    let mut request = request();
    request.byte_limit = limit;
    let result = http::query(
        &origin,
        false,
        &"synthetic-token".into(),
        "Culprit.Delivery;encoding",
        request.encode("db", "id").unwrap(),
        &request.columns,
        request.row_limit,
        limit,
    );
    let sent = server.join().unwrap().to_ascii_lowercase();
    assert!(sent.contains("accept-encoding: gzip"));
    result
}

#[test]
fn query_decodes_gzip_and_identity_without_weakening_completion_or_byte_limits() {
    let value = "measured-é".repeat(256);
    let valid = result_frames(false, &value);
    let compressed = gzip(&valid);
    assert!(compressed.len() < valid.len());
    for (encoding, body) in [("gzip", compressed.clone()), ("identity", valid.as_bytes().to_vec())] {
        let table = encoded_query(encoding, body, valid.len()).unwrap();
        assert_eq!(table.rows, vec![vec![json!(value)]]);
    }
    assert!(encoded_query("gzip", compressed, valid.len() - 1).is_err());
    assert!(encoded_query("gzip", gzip(&result_frames(true, "native")), valid.len()).is_err());
}

#[test]
fn corrupt_gzip_trailers_additional_data_and_unsupported_encodings_are_rejected() {
    let valid = result_frames(false, "native");
    let body = gzip(&valid);
    let mut corrupt = body.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let truncated = body[..body.len() - 1].to_vec();
    let limit = 4096;
    for bytes in [corrupt, truncated, [body.clone(), gzip("unexpected")].concat(), [body, vec![0x1f]].concat()] {
        assert!(encoded_query("gzip", bytes, limit).is_err());
    }
    for codec in ["br", "gzip, identity", "identity\r\nContent-Encoding: gzip"] {
        assert!(encoded_query(codec, valid.as_bytes().to_vec(), limit).is_err());
    }
}
