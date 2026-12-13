//! Exercise native declarations with bounded evidence before any transport or Core union conversion.
use super::{
    fixture::{BACKEND, NODE, OTHER_NODE, Reader, context, row},
    fixture_owner,
    history::StoredPlan,
    operational::OperationalCapture,
    paged::PageCapture,
    probe,
    progress::Request,
    trust,
    waits::WaitWindow,
};
use crate::paged_capture::{PageRead, SchemaRead};
use culprit_model::{Result, waits::WaitClass};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SnapshotScope,
    text_query::{ArrayParameter, Row},
};
use std::{
    cell::Cell,
    time::{Duration, Instant},
};

const STARTED: &str = "2020-01-01T05:00:00Z";
const HOST: &str = "fixture.invalid";
const PORT: u16 = 5433;

fn scripted(replies: Vec<Result<Vec<Row>>>) -> Reader {
    Reader { replies: replies.into(), ..Default::default() }
}

fn local_probe() -> Vec<Result<Vec<Row>>> {
    let mut replies = context(NODE, STARTED);
    replies.truncate(2);
    replies
}

#[tokio::test]
async fn page_header_and_settings_request_share_the_owner_budget_and_native_source() {
    let owner = fixture_owner();
    let budget = CollectionBudget { max_snapshot_rows: 10, page_rows: 5, ..Default::default() };
    let mut capture = PageCapture::new(HOST.into(), PORT, owner, PageRead::Schema(SchemaRead::Settings), budget);
    let mut replies = context(NODE, STARTED);
    replies.extend(context(OTHER_NODE, STARTED));
    let mut reader = scripted(replies);
    assert!(capture.request().is_err());
    assert!(capture.decode(&[]).is_err());
    assert!(capture.recheck(&mut reader).await.is_err());
    assert!(reader.calls.is_empty());
    let header = capture.describe(&mut reader).await.unwrap();
    assert_eq!(header.node, NODE);
    assert_eq!(header.owner.id(), owner.id());
    assert!(capture.describe(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 3);
    let query = capture.request().unwrap();
    assert_eq!(query.limit, 11);
    assert!(query.sql.contains("$1"));
    let Some(ArrayParameter::Text(names)) = query.parameter else { panic!("expected a separate settings name array") };
    assert_eq!(names, crate::settings::READ.names().collect::<Vec<_>>());
    assert!(capture.decode(&[]).unwrap().is_empty());
    reader.notices += 1;
    let check = capture.recheck(&mut reader).await.unwrap();
    assert!(!check.unchanged);
    assert!(matches!(check.scopes.as_slice(), [SnapshotScope::Available { complete: false, .. }]));
    assert!(reader.replies.is_empty());
}

#[tokio::test]
async fn operational_cancellation_stops_before_another_native_read_and_exposes_no_partial_batch() {
    let mut replies = context(NODE, STARTED);
    replies.push(Err(CollectionStop::Cancelled.error()));
    let mut reader = scripted(replies);
    let mut capture = OperationalCapture::new(HOST.into(), PORT, CollectionBudget::default());
    capture.describe(&mut reader).await.unwrap();
    let error = capture.begin(&mut reader).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert!(capture.take_rows().is_err());
    assert!(capture.recheck(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 4);
}

#[tokio::test]
async fn ambiguous_activity_is_never_permission_to_plan() {
    let mut replies = local_probe();
    let observation = row(&[("state", Some("active")), ("query", Some("SELECT 1")), ("own", Some("t"))]);
    replies.push(Ok(vec![observation.clone(), observation]));
    let mut reader = scripted(replies);
    let session = format!("{NODE}/42/{BACKEND}");
    let result = Request::parse(&session).unwrap().observe(&mut reader, true, fixture_owner()).await;
    assert!(result.is_err());
    assert_eq!(reader.calls.len(), 3);
}

#[tokio::test]
async fn an_ambiguous_extension_schema_never_becomes_an_owned_statement() {
    let schema = row(&[("schema", Some("public"))]);
    let mut reader = scripted(vec![Ok(vec![schema.clone(), schema])]);
    let result = trust::own_ysql_text_from(&mut reader, "42", false, fixture_owner().spec()).await;
    assert!(result.is_err());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn pooled_or_unknown_session_cannot_host_virtual_indexes() {
    for rows in [vec![], vec![row(&[("backend_type", Some("yb-conn-mgr worker connection"))])]] {
        assert!(probe::require_virtual_index_session(&mut scripted(vec![Ok(rows)])).await.is_err());
    }
    let backend = row(&[("backend_type", Some("client backend"))]);
    assert!(probe::require_virtual_index_session(&mut scripted(vec![Ok(vec![backend])])).await.is_ok());
}

#[test]
fn stored_plan_keys_accept_only_signed_native_ids_before_acquisition() {
    assert!(StoredPlan::parse("-42", "-7").is_ok());
    assert!(StoredPlan::parse("", "7").is_err());
    assert!(StoredPlan::parse("42", "18446744073709551615").is_err());
}

#[tokio::test]
async fn typed_waits_use_measured_time_and_never_promote_missing_state_to_a_known_count() {
    let mut replies = local_probe();
    for _ in 0..2 {
        replies.push(Ok(vec![
            row(&[
                ("state", Some("active")),
                ("kind", Some("RPCWait")),
                ("event", Some("CatalogRead")),
                ("n", Some("2")),
            ]),
            row(&[("state", None), ("n", Some("42"))]),
        ]));
    }
    let clock = Cell::new(Instant::now());
    let mut reader = scripted(replies);
    let sample = WaitWindow::new(1)
        .unwrap()
        .observe(
            &mut reader,
            || clock.get(),
            |deadline| {
                clock.set(deadline + Duration::from_millis(250));
                std::future::ready(())
            },
        )
        .await
        .unwrap();
    assert_eq!(sample.seconds, 1.25);
    assert_eq!(sample.total_ms, 2_500.0);
    assert_eq!(sample.active_sessions, None);
    assert_eq!(sample.categories.len(), 1);
    assert_eq!(sample.categories[0].category, Some(WaitClass::Rpc));
    assert!(reader.replies.is_empty());
}

#[tokio::test]
async fn catalog_estimates_keep_their_database_node_and_relation_type() {
    use crate::{
        catalog_scan::{OriginalCatalogRow, OriginalRelation},
        paged_capture::PageRow,
    };
    use culprit_model::{
        MeasurementScope, NativeIdentity, catalog::CatalogEvidence, runtime_measurement::MeasurementValue,
    };
    let mut capture = PageCapture::new(
        HOST.into(),
        PORT,
        fixture_owner(),
        PageRead::Schema(SchemaRead::Tables),
        CollectionBudget::default(),
    );
    let mut reader = scripted(context(NODE, STARTED));
    let header = capture.describe(&mut reader).await.unwrap();
    let relation = |kind, db: &str, estimate| {
        PageRow::Relation(OriginalCatalogRow {
            identity: NativeIdentity::new("23").qualified("database_oid", db),
            relation: kind,
            properties: [("name".into(), "orders".into())].into(),
            estimate,
        })
    };
    let table = relation(OriginalRelation::Table, "42", Some(13.5));
    let CatalogEvidence::Counters(observed) = header.catalog(table).unwrap() else { panic!("missing counters") };
    assert_eq!(observed.catalog.object_type, "docdb-table");
    assert_eq!(observed.catalog.identity.qualifiers["node"], NODE);
    assert_eq!(observed.catalog.identity, observed.counters.identity);
    assert_eq!(observed.counters.scope, MeasurementScope::Node);
    assert_eq!(observed.counters.counters[0].value, MeasurementValue::Real(13.5));
    let without_estimate = relation(OriginalRelation::Table, "42", None);
    let CatalogEvidence::Counters(unknown) = header.catalog(without_estimate).unwrap() else {
        panic!("missing counters")
    };
    assert!(unknown.counters.counters.is_empty());
    assert!(header.catalog(relation(OriginalRelation::Table, "99", None)).is_err());
    assert!(header.catalog(relation(OriginalRelation::Index, "42", None)).is_err());
}
