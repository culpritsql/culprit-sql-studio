use super::*;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

fn identity() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("fixture".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

fn edition() -> std::result::Result<Vec<NativeRow>, ScriptError> {
    Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])])
}

pub(in super::super) fn replies() -> Replies {
    vec![
        edition(),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
        Ok(vec![database_sample_row("2020-01-01T06:00:15Z"), database_sample_row("2020-01-01T06:00:30Z")]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
    ]
}

#[tokio::test]
async fn paged_exports_validate_native_lookahead_and_verify_the_same_selection() {
    let mut request = request();
    request.budget.page_rows = 1;
    let (mut source, trace) = source(
        vec![
            edition(),
            Ok(vec![identity()]),
            Ok(vec![inventory_row()]),
            Ok(vec![database_sample_row("2020-01-01T06:00:15Z"), database_sample_row("2020-01-01T06:00:30Z")]),
            Ok(vec![database_sample_row("2020-01-01T06:00:30Z")]),
            Ok(vec![identity()]),
            Ok(vec![inventory_row()]),
        ],
        &request,
        None,
    );
    let description = source.describe().await.unwrap();
    assert_eq!(description.source, culprit_core::source_id::RESOURCES);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected sample page")
    };
    assert_eq!(records.len(), 1);
    let cursor = next_cursor.unwrap();
    assert_eq!(cursor, "2020-01-01T06:00:15.000000000Z");
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, Some(&cursor)).await.unwrap()
    else {
        panic!("expected final page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert_eq!(source.query_count(), 7);
}

#[tokio::test]
async fn invalid_native_lookahead_retires_export_without_authorizing_a_reread() {
    let mut request = request();
    request.budget.page_rows = 1;
    let (mut source, _) = source(
        vec![
            edition(),
            Ok(vec![identity()]),
            Ok(vec![inventory_row()]),
            Ok(vec![database_sample_row("2020-01-01T06:00:15Z"), database_sample_row("2020-01-01T06:00:15Z")]),
            Ok(vec![database_sample_row("2020-01-01T06:00:15Z"), database_sample_row("2020-01-01T06:00:30Z")]),
        ],
        &request,
        None,
    );
    source.describe().await.unwrap();
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    let calls = source.query_count();
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls);
}

#[tokio::test]
async fn empty_retention_does_not_claim_complete_coverage() {
    let empty = replace(
        &inventory_row(),
        &[
            ("available_from", Val::Null),
            ("available_until", Val::Null),
            ("selected_count", Val::Int(0)),
            ("retained_count", Val::Int(0)),
            ("selected_first", Val::Null),
            ("selected_last", Val::Null),
            ("replica_role", Val::Null),
        ],
    );
    let (mut source, _) = source(vec![edition(), Ok(vec![identity()]), Ok(vec![empty])], &request(), None);
    let description = source.describe().await.unwrap();
    assert!(!description.observation.covers_request());
}

#[tokio::test]
async fn a_replica_change_in_the_native_page_cannot_publish_or_advance_an_export() {
    let (mut source, _) = source(
        vec![
            edition(),
            Ok(vec![identity()]),
            Ok(vec![inventory_row()]),
            Ok(vec![replace(&database_sample_row("2020-01-01T06:00:15Z"), &[("replica_role", Val::Int(1))])]),
            Ok(vec![database_sample_row("2020-01-01T06:00:15Z"), database_sample_row("2020-01-01T06:00:30Z")]),
        ],
        &request(),
        None,
    );
    source.describe().await.unwrap();
    let error = source.read_page(TelemetryStream::ResourceSamples, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    let calls = source.query_count();
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls);
}

#[tokio::test]
async fn premature_or_repeated_verification_and_closed_observations_never_send_sql() {
    let (mut source, _) = source(replies(), &request(), None);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 0);
    source.describe().await.unwrap();
    let calls = source.query_count();
    assert!(source.describe().await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls);
    source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap();
    source.finish().await.unwrap();
    let calls = source.query_count();
    assert!(source.finish().await.is_err());
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert_eq!(source.query_count(), calls);
    let _ = source.close().await;
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), calls);
}
