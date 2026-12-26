use super::*;
use crate::{
    resources::test_support::*,
    value::{Rec, Val},
};
use culprit_mssql_knowledge::resources::reads::history::fixture::inventory_row;
use culprit_mssql_knowledge::resources::reads::history::fixture::{latest_row, row};

fn identity() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("fixture".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

fn reader(replies: Vec<crate::read::ReadResult<Vec<Rec>>>) -> fixtures::Reader {
    fixtures::database(FakeRead::new(replies), CollectionBudget::default())
}

fn single_row_pages(replies: Vec<crate::read::ReadResult<Vec<Rec>>>) -> fixtures::Reader {
    let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    fixtures::database(FakeRead::new(replies), budget)
}

/// An approved history of a Hyperscale database, whose connection may change before its last read.
pub(super) fn approved(budget: CollectionBudget, changed: bool) -> fixtures::Reader {
    let mut database =
        culprit_model::DatabaseIdentity::server(culprit_mssql_knowledge::ID, "fixture", "fixture.invalid", 1433, None);
    database.incarnation = Some("logical-guid".into());
    let point = |at| replace(&row(at), &[("database_edition", Val::Text("Hyperscale".into()))]);
    let pressure = replace(
        &latest_row("2020-01-01T06:01:55Z"),
        &[
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("max_worker_percent", Val::Float(1.0)),
            ("avg_log_write_percent", Val::Float(5.0)),
        ],
    );
    let approval = crate::telemetry::scripted_profile::builtin(
        database.into(),
        culprit_protocol::SourcePartition::Target,
        Some(true),
        || true,
    );
    let io = FakeRead::new(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![pressure]),
        Ok(vec![inventory_row()]),
        Ok(vec![point("2020-01-01T06:00:15Z"), point("2020-01-01T06:00:30Z")]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
    ])
    .with_generation(1);
    let io = if changed { io.change_generation_at(6) } else { io };
    fixtures::database(io.with_binding(approval.guard().clone()), budget)
}

#[tokio::test]
async fn builtin_hyperscale_history_checks_database_pressure_and_rechecks_native_generation() {
    for changed in [false, true] {
        let mut reader = approved(CollectionBudget::default(), changed);
        reader.observe().await.unwrap();
        let samples = reader.read_page(TelemetryStream::ResourceSamples, None).await.unwrap();
        assert!(matches!(samples, ResourceHistoryPage::Page { records, .. } if records.len() == 2));
        let result = reader.recheck().await;
        if changed {
            assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::SourceChanged);
        } else {
            assert!(result.unwrap());
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn paged_exports_validate_native_lookahead_and_verify_the_same_selection() {
    let mut source = single_row_pages(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
        Ok(vec![row("2020-01-01T06:00:30Z")]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
    ]);
    let header = source.observe().await.unwrap();
    assert!(matches!(header.inventory, ResourceHistoryInventory::Database(_)));
    let ResourceHistoryPage::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected sample page")
    };
    assert_eq!(records.len(), 1);
    let cursor = next_cursor.unwrap();
    assert_eq!(cursor, "2020-01-01T06:00:15.000000000Z");
    let ResourceHistoryPage::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, Some(&cursor)).await.unwrap()
    else {
        panic!("expected final page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    assert!(source.recheck().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.read.session().closed, 1);
    assert_eq!(source.query_count(), 7);
}

#[tokio::test]
async fn invalid_native_lookahead_fails_the_page_without_advancing_the_pager() {
    let mut source = single_row_pages(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:15Z")]),
    ]);
    source.observe().await.unwrap();
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.read.session().closed, 1);
}

#[tokio::test]
async fn changing_source_identity_or_inventory_cannot_verify_a_capture() {
    for (identity, inventory) in [
        (
            replace(&identity(), &[("physical_incarnation", Val::Text("different-physical-guid".into()))]),
            inventory_row(),
        ),
        (identity(), replace(&inventory_row(), &[("selected_last", Val::Text("2020-01-01T06:00:45Z".into()))])),
    ] {
        let mut source = reader(vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![self::identity()]),
            Ok(vec![inventory_row()]),
            Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
            Ok(vec![identity]),
            Ok(vec![inventory]),
        ]);
        source.observe().await.unwrap();
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap();
        assert!(!source.recheck().await.unwrap());
    }
}

#[tokio::test]
async fn export_primary_policy_is_explicit_and_does_not_relabel_secondary_samples() {
    let mut source = reader(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![replace(&inventory_row(), &[("replica_role", Val::Int(1))])]),
    ]);
    let error = source.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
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
    let mut source =
        reader(vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Ok(vec![identity()]), Ok(vec![empty])]);
    let header = source.observe().await.unwrap();
    let ResourceHistoryInventory::Database(history) = header.inventory else {
        panic!("expected database resource history")
    };
    assert!(!history.covers_request());
}

#[tokio::test]
async fn a_replica_change_in_the_native_page_stops_the_read() {
    let mut source = reader(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
        Ok(vec![replace(&row("2020-01-01T06:00:15Z"), &[("replica_role", Val::Int(1))])]),
    ]);
    source.observe().await.unwrap();
    let error = source.read_page(TelemetryStream::ResourceSamples, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 4);
}

#[tokio::test]
async fn premature_page_or_recheck_before_observe_never_sends_sql() {
    let mut source = reader(vec![]);
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert!(source.recheck().await.is_err());
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn retiring_resource_description_requires_explicit_native_close() {
    let mut io = FakeRead::new(vec![]).pause_on_query(1);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut source = fixtures::database(io, CollectionBudget::default());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(source.read.session().closed, 1);
}

#[tokio::test]
async fn archive_pages_require_positive_primary_role_and_cannot_upgrade_unknown_or_other_native_roles() {
    for role in [Val::Null, Val::Int(1), Val::Int(2), Val::Int(3)] {
        let mut source = reader(vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![inventory_row()]),
            Ok(vec![replace(&row("2020-01-01T06:00:15Z"), &[("replica_role", role)])]),
        ]);
        source.observe().await.unwrap();
        let error = source.read_page(TelemetryStream::ResourceSamples, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.read.session().closed, 1);
    }
}

#[tokio::test]
async fn failed_resource_reobservation_retires_the_first_inventory_and_cursor() {
    let mut source = single_row_pages(vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![inventory_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
        Err(ReadError::Stopped(CollectionStop::TimedOut)),
    ]);
    source.observe().await.unwrap();
    let ResourceHistoryPage::Page { next_cursor: Some(cursor), .. } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected a paged result")
    };
    let error = source.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    let attempts = source.query_count();
    assert!(source.read_page(TelemetryStream::ResourceSamples, Some(&cursor)).await.is_err());
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert!(source.recheck().await.is_err());
    assert_eq!(source.query_count(), attempts);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_resource_history_that_stops_names_its_part_and_leaves_the_page_to_the_collector() {
    let replies = || {
        vec![
            Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![inventory_row()]),
            Ok(vec![row("2020-01-01T06:00:15Z")]),
            Err(ReadError::Stopped(CollectionStop::TimedOut)),
        ]
    };
    for (failing, step) in [(1, ReadStep::Describe), (3, ReadStep::Page), (4, ReadStep::Recheck)] {
        let mut replies = replies();
        replies[failing] = Err(ReadError::Stopped(CollectionStop::TimedOut));
        let mut source = reader(replies);
        let ended = async {
            source.observe().await?;
            // A page that stopped isn't an error, and the collector doesn't ask for the last check after it.
            match source.read_page(TelemetryStream::ResourceSamples, None).await? {
                ResourceHistoryPage::Page { .. } => source.recheck().await.map(drop),
                ResourceHistoryPage::Stopped(reason) => Err(reason.error()),
            }
        };
        assert!(ended.await.is_err());
        let _ = source.close().await;
        let read = source.stopped_read().unwrap();
        assert_eq!((read.step, read.page), (Some(step), None), "{failing}");
    }
}
