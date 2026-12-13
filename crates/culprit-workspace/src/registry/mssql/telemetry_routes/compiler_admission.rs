//! Composed SQL Server focused compiler-admission tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::CompilationAdmissionMembership;

use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::coverage::SourceState;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

fn waiter_row() -> NativeRow {
    replace(
        &activity_metadata_row(42),
        &[
            ("wait_type", Val::Text("RESOURCE_SEMAPHORE_QUERY_COMPILE".into())),
            ("wait_ms", Val::Int(5_000)),
            ("wait_resource", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

fn gateway_row() -> NativeRow {
    NativeRow::of(&[
        ("pool_id", Val::Int(2)),
        ("name", Val::Text("Big Gateway".into())),
        ("max_count", Val::Int(1)),
        ("active_count", Val::Int(1)),
        ("waiter_count", Val::Int(2)),
        ("threshold_factor", Val::Int(8)),
        ("threshold", Val::Int(9_007_199_254_740_993)),
        ("is_active", Val::Bool(true)),
    ])
}

fn statement_details(id: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("matched", Val::Int(1)),
        ("encrypted", Val::Bool(false)),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
    ])
}

fn replies(row: NativeRow, enrich: bool, changed_final: bool) -> Replies {
    let mut replies = vec![Ok(vec![azure_platform()]), Ok(vec![database_context(5)]), Ok(vec![row])];
    if enrich {
        replies
            .extend([Ok(vec![statement_details(42, "SELECT * FROM dbo.orders WHERE id=42")]), Ok(vec![gateway_row()])]);
    }
    replies.push(Ok(vec![database_context(5)]));
    let last = if changed_final {
        replace(&database_context(5), &[("physical_incarnation", Val::Text("changed-completion-owner".into()))])
    } else {
        database_context(5)
    };
    replies.push(Ok(vec![last]));
    replies
}

async fn request() -> CollectionRequest {
    let (_, focus) = activity_focus(waiter_row(), "synthetic-compiler-parent", b"synthetic-compiler-parent").await;
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
            Box::new(focus),
        ),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn focused_source_binds_exact_question_raw_receipts_and_confirmed_completion() {
    let req = request().await;
    let (mut source, _) = source(replies(waiter_row(), true, false), &req, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&req).is_ok());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(records.len(), 2);
    assert!(next_cursor.is_none());
    for record in records {
        export_roundtrip(&description, "synthetic-compiler-focus", record);
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_final_owner_change_cannot_complete_and_a_generic_snapshot_cannot_replace_the_question() {
    let req = request().await;
    let (mut source, _) = source(replies(waiter_row(), true, true), &req, None);
    let description = source.describe().await.unwrap();
    let mut generic = req;
    generic.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::CompilerAdmission,
    )));
    assert!(description.matches_request(&generic).is_err());
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_absent_or_unverified_waiter_never_declares_an_unread_gateway_population_empty() {
    let req = request().await;
    for unverified in [false, true] {
        let row = if unverified {
            replace(&waiter_row(), &[("request_generation", Val::Text("2020-01-01T07:58:01".into()))])
        } else {
            replace(&waiter_row(), &[("wait_type", Val::Text("RESOURCE_SEMAPHORE".into()))])
        };
        let (mut source, _) = source(replies(row, false, false), &req, None);
        let description = source.describe().await.unwrap();
        let SourceObservation::Snapshot {
            snapshot,
            scope: Some(EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result })),
            ..
        } = &description.observation
        else {
            panic!()
        };
        assert_eq!(
            result.membership,
            if unverified {
                CompilationAdmissionMembership::Unverified
            } else {
                CompilationAdmissionMembership::NotObserved
            }
        );
        assert_eq!(snapshot.records, 0);
        assert_eq!(snapshot.sources[0].state, SourceState::Partial);
        assert!(!snapshot.sources[0].complete_scope, "no gateway query ran, so no gateway absence was established");
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!()
        };
        assert!(records.is_empty() && next_cursor.is_none());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(
            source.query_count(),
            5,
            "only platform, owner, original request and final owner proofs; no enrichment or gateway query"
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
