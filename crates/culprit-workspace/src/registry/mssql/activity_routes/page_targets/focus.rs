//! Composed focus admission and bound page-wait snapshot redaction through `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{capture_page_waits, wait_focus_from};
use crate::registry::mssql::MssqlBinding;
use culprit_core::{
    TelemetryProvider,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::identity::NativeIdentity;
use culprit_mssql_provider::native_test_support::scripted::{self, page_targets as native};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

#[tokio::test]
async fn bound_coordinator_and_task_page_wait_snapshots_redact_private_sql_literals() {
    let (_, coordinator_pages) =
        capture_page_waits(native::coordinator_replies(vec![native::page_wait(42, "PAGELATCH_EX", "7:1:4144")])).await;
    assert_eq!(coordinator_pages.len(), 1);
    assert!(!serde_json::to_string(&coordinator_pages).unwrap().contains("private-page-canary"));

    let (_, task_pages) = capture_page_waits(native::task_replies(vec![
        native::task_row("0000000000000101", 1),
        native::task_row("0000000000000102", 2),
    ]))
    .await;
    assert_eq!(task_pages.len(), 2);
    assert!(!serde_json::to_string(&task_pages).unwrap().contains("private-task-canary"));
}

#[tokio::test]
async fn foreign_source_or_non_native_statement_token_is_rejected_by_binding_before_any_work() {
    let row = native::page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let (description, pages) = capture_page_waits(native::coordinator_replies(vec![row])).await;
    let base = wait_focus_from(&description, &pages[0]);
    for foreign_source in [false, true] {
        let mut focus = base.clone();
        if foreign_source {
            focus.participant_mut().source = "foreign-native-source".into();
        } else {
            focus.participant_mut().statement_identity = NativeIdentity::new("looks like a statement");
            focus.participant_mut().original.statement_identity = Some(focus.participant().statement_identity.clone());
        }
        assert!(focus.is_valid());
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                Box::new(focus),
            ),
            budget: CollectionBudget::default(),
        };
        let (provider, trace) = scripted::provider("fixture.invalid", 1433, Some(7), vec![]).unwrap();
        let opened = MssqlBinding(provider).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request));
        match opened {
            Err(_) => {}
            Ok(mut source) => {
                assert!(source.describe().await.is_err());
                assert_eq!(source.query_count(), 0);
                assert_eq!(source.close().await, SourceShutdown::Quiescent);
            }
        }
        assert!(trace.calls().is_empty());
    }
}

#[tokio::test]
async fn focused_wait_capture_binds_original_focus_scope_through_installed_binding() {
    let row = native::page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let (description, pages) = capture_page_waits(native::coordinator_replies(vec![row.clone()])).await;
    let focus = wait_focus_from(&description, &pages[0]);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(focus.clone()),
        ),
        budget: CollectionBudget::default(),
    };
    let (provider, _) =
        scripted::provider("fixture.invalid", 1433, Some(7), native::coordinator_replies(vec![row])).unwrap();
    let mut source =
        MssqlBinding(provider).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).unwrap();
    let described = source.describe().await.unwrap();
    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::FocusedPageWaitScope { result })), ..
    } = &described.observation
    else {
        panic!("focused page wait scope")
    };
    assert_eq!(result.focus, focus);
    assert!(result.permits_page_lookup());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("focused page wait operational page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
