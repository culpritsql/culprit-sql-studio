//! Composed focus admission and bound page-wait snapshot redaction through `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{capture_page_waits, wait_focus_from};
use crate::MssqlBinding;
use culprit_core::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{CaptureIdentity, identity::NativeIdentity, resources::SequenceCapacity};
use culprit_mssql_provider::native_test_support::scripted::{self, page_targets as native};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream, captured_snapshot::CapturedPopulation,
};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};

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
            focus.participant_mut().statement_identity = Some(NativeIdentity::new("looks like a statement"));
            focus.participant_mut().original.statement_identity = focus.participant().statement_identity.clone();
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
        let opened = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request));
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
    let page = followed_page(native::page_wait(42, "PAGELATCH_EX", "7:1:4144")).await;
    assert!(page.statement_identity.is_some());
}

#[tokio::test]
async fn a_request_that_awaits_its_next_command_is_followed_to_its_page_through_the_installed_binding() {
    let page = followed_page(native::awaiting_command(&native::page_wait(42, "PAGELATCH_EX", "7:1:4144"))).await;
    assert!(page.statement_identity.is_none() && page.request.statement_identity.is_none());
    assert_eq!(page.request.command.as_deref(), Some("AWAITING COMMAND"));
    assert!(page.target.is_some(), "the page behind the wait is named");
}

async fn followed_page(row: culprit_mssql::row::NativeRow) -> PageWaitObservation {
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
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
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
    let record = records.into_iter().next().unwrap();
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))),
        ..
    }) = &record
    else {
        panic!("focused page wait observation")
    };
    let page = (**page).clone();
    assert_page_authority(&described, record);
    page
}

#[tokio::test]
async fn page_wait_population_rejects_an_unrelated_body_under_the_same_source_and_key() {
    let row = native::page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let (source, mut pages) = capture_page_waits(native::coordinator_replies(vec![row])).await;
    let page = pages.pop().unwrap();
    let record = Observation::engine_sample(
        source.source.clone(),
        page.key().unwrap(),
        EngineFact::Mssql(MssqlFact::PageWait(Box::new(page))),
    );
    assert_page_authority(&source, TelemetryRecord::Operational(record));
}

fn assert_page_authority(source: &CollectionDescription, record: TelemetryRecord) {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "page-authority".into(), revision: None };
    let exported = ExportedRecord::new_in(source, &capture, record, owner).unwrap();
    exported.record.validate_retained_native_row(source).unwrap();

    let TelemetryRecord::Operational(row) = exported.record else { panic!("expected page wait") };
    source.validate_population([&row], true).unwrap();
    let unrelated = Observation::sample(
        row.source,
        row.key,
        ObservationBody::Sequence(SequenceCapacity {
            name: "order_no".into(),
            table: None,
            current: "5".into(),
            increment: "1".into(),
            minimum: "1".into(),
            maximum: "100".into(),
            cycles: false,
            allocated: true,
        }),
    );
    assert!(unrelated.is_valid());
    assert!(source.validate_population([&unrelated], true).is_err());
    let substituted = TelemetryRecord::Operational(unrelated);
    assert!(ExportedRecord::new_in(source, &capture, substituted.clone(), owner).is_err());
    assert!(substituted.validate_retained_native_row(source).is_err());
}
