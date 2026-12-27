//! Exact incident discovery uses the same public report as a point lookup.
use super::*;
use culprit_protocol::PublishedResourceWindow;
use serde_json::{Value, json};

async fn request(query: &Value, reply: Arc<IncidentReply>) -> HttpResponse {
    let reader = Arc::new(StubReader {
        incident_reply: Some(reply),
        window_reply: Some(Arc::new(|_| panic!("an incident read must not open the workload"))),
        ..Default::default()
    });
    let api =
        ArchiveApi::new(test_connection(), reader.clone(), reader, Arc::new(culprit_portable_roster::builtin_roster()));
    let body = serde_json::to_vec(query).unwrap();
    api.dispatch("POST", "/api/archive/incident", None, &body, &CancellationToken::new()).await
}

/// Reuse the populated archive disclosure fixture, including its private statement and client.
pub(super) async fn same_disclosure(selector: &PublishedResourceSelector, report: &IncidentReadReport, point: &[u8]) {
    let window = PublishedResourceWindow { from: report.from.clone(), until: report.until.clone() };
    let as_of = report.recorded_before.clone();
    let query = json!({"connection":test_connection().reference, "resource":selector, "window":window, "as_of":as_of});
    let reply = report.clone();
    let response = request(
        &query,
        Arc::new(move |time| {
            assert_eq!(time, IncidentTime::Window { window: &window, as_of: &as_of });
            Ok(reply.clone())
        }),
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, point);

    for field in ["from", "until", "as_of"] {
        let mut wrong = report.clone();
        let clock = match field {
            "from" => &mut wrong.from,
            "until" => &mut wrong.until,
            _ => &mut wrong.recorded_before,
        };
        *clock = "2020-01-01T12:04:59Z".into();
        let response = request(&query, Arc::new(move |_| Ok(wrong.clone()))).await;
        assert_ne!(response.status, 200, "{field}");
        let error: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(error, json!(culprit_model::error_detail::DeliveryProblem::DestinationChanged.error()));
    }
}

#[tokio::test]
async fn rejects_mixed_clocks_workload_fields_and_invalid_windows_before_discovery() {
    let [base, _] = window_comparison::query().windows();
    let valid = json!({"connection":test_connection().reference, "resource":base.resource, "window":base.window, "as_of":base.as_of});
    for (field, value) in [
        ("around", json!(base.as_of)),
        ("view", json!("compatible-workload")),
        ("after", Value::Null),
        ("page_rows", json!(1)),
        ("as_of", json!("bad-clock")),
        ("as_of", json!("2020-01-01T10:00:00+02:00")),
        ("window", json!({"from":"2019-12-30T00:00:00Z","until":base.window.until})),
        ("window", json!({"from":base.window.until,"until":base.window.from})),
    ] {
        let mut query = valid.clone();
        query[field] = value;
        let response = request(&query, Arc::new(|_| panic!("invalid request reached the archive"))).await;
        assert_eq!(response.status, 400, "{field}");
    }
    for key in ["window", "as_of"] {
        let mut query = valid.clone();
        query.as_object_mut().unwrap().remove(key);
        let response = request(&query, Arc::new(|_| panic!("incomplete clocks reached the archive"))).await;
        assert_eq!(response.status, 400, "{key}");
    }
}
