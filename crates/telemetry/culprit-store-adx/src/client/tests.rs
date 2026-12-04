use super::*;
use std::io::Write;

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
            &"synthetic-token".into(),
            "Culprit.Delivery;bounded",
            request.encode("db", "id").unwrap(),
            &request.columns,
            request.row_limit,
            request.byte_limit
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
        let body = json!([
            {"FrameType":"DataSetHeader","Version":"v2.0","IsProgressive":false},
            {"FrameType":"DataTable","TableId":0,"TableKind":"PrimaryResult","Columns":[{"ColumnName":"RecordId","ColumnType":"string"}],"Rows":[["native"]]},
            {"FrameType":"DataSetCompletion","HasErrors":has_errors,"Cancelled":false}
        ]).to_string();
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
        }
        let sent = server.join().unwrap().to_ascii_lowercase();
        assert!(sent.starts_with(&format!("post /{REQUEST_MARKER}/v2/rest/query ")));
        assert!(sent.contains("x-ms-readonly: true"));
    }
}

#[test]
fn raw_census_batches_fit_actual_query_contract_and_keep_every_cohort_row_and_expected_class() {
    let batches = crate::emulator::query_helpers::census::raw_batches(
        &culprit_model::ComponentVersion::package("controlled-gold-analyzer", "1", None),
        "controlled-rules-1",
    );
    assert!(batches.len() > 1, "the complete corpus cannot fit in one bounded query");
    let mut case_ids = Vec::new();
    let mut rows = 0;
    let mut expected_classes = 0;
    for batch in batches {
        assert!(
            !batch
                .request
                .encode("CulpritFixture", "Culprit.Delivery;raw-census-contract")
                .expect("every actual emulator batch must satisfy the production request owner")
                .is_empty()
        );
        let prefix = format!("oracle-case-{:03}-", batch.cases.start);
        assert!(batch.request.text.contains(&prefix) || batch.cases.start == 0);
        for expected in &batch.expected {
            let resource = expected[0].as_str().unwrap();
            let (case, _) = resource.strip_prefix("oracle-case-").unwrap().split_once('-').unwrap();
            assert!(
                batch.cases.contains(&case.parse::<usize>().unwrap()),
                "expected classes keep their original global cohort IDs"
            );
        }
        assert!(
            batch.expected.windows(2).all(|pair| {
                let key = |row: &[Value]| row[..6].iter().map(Value::to_string).collect::<Vec<_>>();
                key(&pair[0]) <= key(&pair[1])
            }),
            "each batch keeps the native key sort order used by its independent oracle"
        );
        case_ids.extend(batch.cases);
        rows += batch.row_count;
        expected_classes += batch.expected.len();
    }
    assert_eq!(case_ids, (0..164).collect::<Vec<_>>(), "each global cohort appears once without splitting its episode");
    assert_eq!(rows, 311);
    assert_eq!(expected_classes, 169);
}
