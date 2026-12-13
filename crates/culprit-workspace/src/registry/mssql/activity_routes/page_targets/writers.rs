//! Composed writer binding and focused counter-role admission tests over `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;

use culprit_mssql_portable::capture::MssqlDataset;

use super::writer_focus;
use crate::registry::mssql::MssqlBinding;
use culprit_model::plan::digest;
use culprit_mssql::request_work::page_waits::writers::{MssqlPageWriteAccess, PageWriteOperation};
use culprit_mssql_provider::native_test_support::scripted::{self, page_targets as native};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use {
    crate::capture_fixtures::page_writer::focused_role_matches,
    culprit_core::{
        Observation, ObservationBody, TelemetryProvider,
        facts::{EngineFact, MssqlFact},
        telemetry::*,
    },
};

#[tokio::test]
async fn bound_writer_investigation_accepts_observation_through_installed_binding() {
    let focus = writer_focus().await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: culprit_core::facts::mssql::page_wait_writers_selection(Box::new(focus.clone())),
        budget: CollectionBudget::default(),
    };
    let (provider, _) = scripted::provider("fixture.invalid", 1433, Some(7), native::writer_replies()).unwrap();
    let mut source =
        MssqlBinding(provider).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let context = description.snapshot_read_context().unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("writer operational page")
    };
    assert!(next_cursor.is_none());
    let [
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWaitWriters(observation))),
            ..
        }),
    ] = records.as_slice()
    else {
        panic!("single writer observation")
    };
    assert!(focus.accepts_observation(&context, observation));
    let writer = &observation.candidates[0];
    assert_eq!(writer.relation, PageWriterRelation::TargetObjectWrite);
    assert_eq!(
        writer.binding.as_ref().unwrap().accesses,
        [MssqlPageWriteAccess { node_id: 1, operation: PageWriteOperation::Insert }]
    );
    assert_eq!(writer.request.as_ref().unwrap().key.session.id, "43");
    assert_eq!(observation.page.as_ref().unwrap().request.key.session.id, "42");
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_counter_role_requires_the_exact_qualified_result_without_filling_generic_context() {
    let writer = writer_focus().await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(writer.waiter.clone()),
        ),
        budget: CollectionBudget::default(),
    };
    let (provider, _) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(7),
        native::coordinator_replies(vec![native::page_wait(42, "PAGELATCH_EX", "7:1:4144")]),
    )
    .unwrap();
    let mut source =
        MssqlBinding(provider).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).unwrap();
    let described = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("focused page wait")
    };
    assert!(next_cursor.is_none());
    let [
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))),
            ..
        }),
    ] = records.as_slice()
    else {
        panic!("single focused page observation")
    };
    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::FocusedPageWaitScope { result })), ..
    } = &described.observation
    else {
        panic!("focused page wait scope")
    };
    let result = (**result).clone();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let generic = described.snapshot_read_context().unwrap();
    assert_eq!(generic.database_writable, None);
    assert!(focused_role_matches(&result, &writer.waiter, page, Some(true)));
    assert_eq!(generic.database_writable, None, "focused admission never fills the generic role");
    assert!(!focused_role_matches(&result, &writer.waiter, page, None));
    assert!(!focused_role_matches(&result, &writer.waiter, page, Some(false)));

    let mut foreign = result.clone();
    foreign.focus.participant_mut().parent.record_id = digest(b"another-original-page-wait");
    assert!(foreign.is_valid());
    assert!(!focused_role_matches(&foreign, &writer.waiter, page, Some(true)));
    for state in [FocusSourceState::Changed, FocusSourceState::Unverified] {
        let mut unavailable = result.clone();
        unavailable.source = state;
        unavailable.request = PageWaitRequestState::Unverified;
        unavailable.wait = PageWaitRelation::Unqualified;
        assert!(unavailable.is_valid());
        assert!(!focused_role_matches(&unavailable, &writer.waiter, page, Some(true)));
    }
    for role in [None, Some(false)] {
        let mut changed = result.clone();
        changed.focus.participant_mut().database_writable = role;
        let matching_original = changed.focus.clone();
        assert!(!focused_role_matches(&changed, &matching_original, page, Some(true)));
    }
}
