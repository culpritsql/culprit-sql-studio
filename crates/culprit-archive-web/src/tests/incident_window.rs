//! Exact incident discovery uses the same public report as a point lookup.
use super::*;
use culprit_protocol::{
    PublishedResourceCursor, PublishedResourcePosition, PublishedResourceWindow, WarehouseWindowView,
};
use serde_json::json;

const PATH: &str = "/api/archive/incident-window";

async fn request(query: &WarehouseWindowQuery, reply: Arc<IncidentReply>) -> HttpResponse {
    let reader = Arc::new(StubReader {
        incident_reply: Some(reply),
        window_reply: Some(Arc::new(|_| panic!("an incident read must not open the workload"))),
        ..Default::default()
    });
    let api =
        ArchiveApi::new(test_connection(), reader.clone(), reader, Arc::new(culprit_portable_roster::builtin_roster()));
    let body = serde_json::to_vec(&json!({"connection": test_connection().reference, "request": query})).unwrap();
    api.dispatch("POST", PATH, None, &body, &CancellationToken::new()).await
}

/// Reuse the populated archive disclosure fixture, including its private statement and client.
pub(super) async fn same_disclosure(selector: &PublishedResourceSelector, report: &IncidentReadReport, point: &[u8]) {
    let query = WarehouseWindowQuery {
        resource: selector.clone(),
        window: PublishedResourceWindow { from: report.from.clone(), until: report.until.clone() },
        as_of: report.recorded_before.clone(),
        view: WarehouseWindowView::CompatibleWorkload,
        page_rows: 1,
        after: None,
    };
    let expected = query.clone();
    let reply = report.clone();
    let response = request(
        &query,
        Arc::new(move |time| {
            assert_eq!(time, IncidentTime::Window { window: &expected.window, as_of: &expected.as_of });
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
async fn rejects_another_view_a_cursor_and_invalid_clocks_before_discovery() {
    let [mut valid, _] = window_comparison::query().windows();
    valid.view = WarehouseWindowView::CompatibleWorkload;
    let mut cursor = valid.clone();
    cursor.after = Some(PublishedResourceCursor {
        selection_key: "a".repeat(64),
        position: PublishedResourcePosition {
            resource_id: "b".repeat(64),
            source_id: "c".repeat(64),
            range_id: "d".repeat(64),
        },
    });
    let mut long = valid.clone();
    long.window.from = "2019-12-30T00:00:00Z".into();
    let mut inverted = valid.clone();
    inverted.window.until = inverted.window.from.clone();
    let mut invalid_selector = valid.clone();
    invalid_selector.resource.namespace_id.clear();
    let requests = [
        WarehouseWindowQuery { view: WarehouseWindowView::PublishedAnswers, ..valid.clone() },
        WarehouseWindowQuery { view: WarehouseWindowView::QueryHistory, ..valid.clone() },
        WarehouseWindowQuery { as_of: "bad-clock".into(), ..valid },
        cursor,
        long,
        inverted,
        invalid_selector,
    ];
    for query in requests {
        let response = request(&query, Arc::new(|_| panic!("invalid request reached the archive"))).await;
        assert_eq!(response.status, 400);
    }
}
