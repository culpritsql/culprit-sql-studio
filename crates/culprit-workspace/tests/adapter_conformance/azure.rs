use culprit_blob_azure::fixture_transport;
use culprit_evidence::delivery::object_store::transport::{ObjectReadTransport, ObjectTransport, WriteCondition};
use culprit_model::error_detail::DeliveryProblem;
use std::{io::Write, sync::Arc};
fn server(response: Vec<u8>) -> (u16, std::thread::JoinHandle<String>) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let request = super::http_fixture::request(&mut socket).unwrap();
        socket.write_all(&response).unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });
    (port, task)
}

#[tokio::test]
#[ignore = "requires the owned loopback Azurite fixture; CULPRIT_TEST_AZURITE_PORT"]
async fn azurite_conditional_checkpoint_and_streamed_payload_roundtrip() {
    let port = std::env::var("CULPRIT_TEST_AZURITE_PORT").expect("owned fixture port").parse::<u16>().unwrap();
    let transport = Arc::new(fixture_transport(port, "/culprittest/recovery/roundtrip"));
    crate::collector_outbox_recovery::verify_recovery_contract(transport).await;
}

#[tokio::test]
async fn read_and_write_rejections_keep_http_class_without_response_data() {
    use culprit_core::telemetry::{FleetInventory, FleetTarget};
    use culprit_model::error::{FailureClass, HttpFailure};
    use culprit_protocol::CollectionSubject;

    let inventory = FleetInventory {
        targets: vec![FleetTarget {
            id: "shop".into(),
            subject: CollectionSubject::Database,
            connection: "shop".into(),
            shard: "alpha".into(),
            admission_group: "shop".into(),
            schedules: vec![],
        }],
    };
    let health =
        culprit_native_collector::collector::health::CollectorHealth::for_assignments(&inventory, "alpha").unwrap();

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
            let is_refused = failure == HttpFailure::Authentication;
            let problem = if is_refused { DeliveryProblem::ArchiveSignIn } else { DeliveryProblem::Transport };
            assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(problem)));
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
            let rendered = format!("{error:?}");
            assert!(!rendered.contains("private-body") && !rendered.contains("127.0.0.1"));
            health.delivery(&Err(error)).unwrap();
            worker.join().unwrap();
        }
    }
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    for class in ["http.authentication", "http.throttled", "http.server"] {
        assert!(metrics.lines().any(|line| {
            line.starts_with("culprit_collector_failure_diagnostics_total{operation=\"delivery\"")
                && line.contains(&format!("class=\"{class}\""))
        }));
    }
    assert!(!metrics.contains("private-body") && !metrics.contains("retry_after_seconds"));
}
