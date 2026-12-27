//! Composed SQL Server page-target, holder and writer binding tests over `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::activity::reads::held::fixture::with_session;
use culprit_mssql::request_work::page_waits::writers::PageWaitWriterRequest;
use culprit_mssql_portable::capture::MssqlDataset;

use crate::MssqlBinding;
use culprit_core::{
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_mssql::row::NativeRow;
use culprit_mssql_provider::native_test_support::scripted::{self, page_targets as native};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION,
    SourcePartition, SourceShutdown, TelemetryStream, batch_id,
};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};

mod focus;
mod holders;
mod writers;

pub(super) async fn capture_activity(rows: Vec<NativeRow>) -> (CollectionDescription, Vec<ActivityObservation>) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let (provider, _) = scripted::provider("fixture.invalid", 1433, Some(7), native::activity_replies(rows)).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let mut observations = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ActivityObservations, cursor.as_deref()).await.unwrap()
        else {
            panic!("activity census page")
        };
        for record in records {
            let TelemetryRecord::Activity(row) = record else { panic!("activity observation") };
            observations.push(*row);
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    (description, observations)
}

pub(super) async fn capture_page_waits(
    replies: Vec<native::Reply>,
) -> (CollectionDescription, Vec<PageWaitObservation>) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        budget: CollectionBudget::default(),
    };
    let (provider, _) = scripted::provider("fixture.invalid", 1433, Some(7), replies).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("page wait operational page")
        };
        for record in records {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))),
                ..
            }) = record
            else {
                panic!("page wait observation")
            };
            pages.push(*page);
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    (description, pages)
}

pub(super) fn wait_focus_from(description: &CollectionDescription, page: &PageWaitObservation) -> ActivityWaitFocus {
    let SourcePartition::InstanceLocal { epoch: Some(epoch), .. } = &description.partition else {
        panic!("qualified instance-local partition")
    };
    let original = page.request.clone();
    let capture = CaptureIdentity {
        observation_id: "original-page-wait".into(),
        revision: Some(CaptureRevision {
            outbox_id: "focused-page-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let resource = original
        .wait
        .as_ref()
        .and_then(|wait| wait.identified_resources.first().cloned())
        .unwrap_or_else(|| page.resource.clone());
    let database_writable = match &description.observation {
        SourceObservation::Snapshot {
            scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { database_writable, .. })),
            ..
        } => *database_writable,
        _ => Some(true),
    };
    ActivityWaitFocus {
        participant: ActivityRequestFocus {
            partition: description.partition.clone(),
            database_writable,
            parent: DiagnosticEvidenceRef {
                origin: Default::default(),
                batch_id: batch_id(&capture.observation_id, TelemetryStream::ActivityObservations).unwrap(),
                capture,
                manifest_sha256: digest(b"original manifest").into(),
                source_scope_id: digest(b"original native scope"),
                stream: TelemetryStream::ActivityObservations,
                native_key: NativeRecordIdentity::Activity(original.key.clone()),
                record_id: digest(b"original row").into(),
                payload_sha256: digest(b"original payload").into(),
                representation_version: REPRESENTATION_VERSION,
                row_ordinal: 0,
            },
            target: description.target.clone(),
            source: culprit_core::source_id::SESSIONS.into(),
            epoch: epoch.clone(),
            original_observed_at: page.observed_from.clone(),
            statement_identity: original.statement_identity.clone(),
            original,
        },
        resource,
    }
}

fn retained_page(
    source: &CollectionDescription,
    page: &PageWaitObservation,
) -> (TelemetryRecord, DiagnosticEvidenceRef) {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity {
        observation_id: "controlled-identity-witness-page".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-identity-witness".into(),
            owner_epoch: "1".into(),
            sequence: "2".into(),
        }),
    };
    let row = culprit_core::Observation::sample(
        page.source.clone(),
        page.key().unwrap(),
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(Box::new(page.clone())))),
    );
    let exported = ExportedRecord::new_in(
        source,
        &capture,
        TelemetryRecord::Operational(row),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(source, &digest(b"controlled identity-witness page manifest"), &exported, 0)
            .unwrap();
    (exported.record, reference)
}

pub(crate) async fn holder_focus() -> PageTaskHolderFocus {
    let (description, pages) = capture_page_waits(native::task_replies(vec![native::holder_task_row()])).await;
    let page = &pages[0];
    let waiter = wait_focus_from(&description, page);
    let (_, reference) = retained_page(&description, page);
    let focus = PageTaskHolderFocus {
        participant: waiter.participant,
        page: reference,
        address: page.observed_address.unwrap(),
        task: page.task_wait.clone().unwrap(),
        target: page.target.clone().unwrap(),
        original_observed_until: page.observed_until.clone(),
    };
    assert!(focus.is_valid());
    focus
}

/// A request as a poll sees it, with its session.
pub(crate) async fn polled_request() -> ActivityObservation {
    capture_activity(vec![with_session(&native::metadata(42), "running")]).await.1.remove(0)
}

pub(crate) async fn writer_focus() -> PageWaitWriterFocus {
    let row = native::page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let (description, pages) = capture_page_waits(native::coordinator_replies(vec![row])).await;
    let page = &pages[0];
    let waiter = wait_focus_from(&description, page);
    let (_, candidates) = capture_activity(vec![native::metadata(43)]).await;
    let candidate = candidates.into_iter().next().unwrap();
    let mut parent = waiter.participant().parent.clone();
    parent.native_key = NativeRecordIdentity::Activity(candidate.key.clone());
    parent.record_id = digest(b"original-candidate").into();
    parent.row_ordinal = 1;
    let (_, reference) = retained_page(&description, page);
    let focus = PageWaitWriterFocus {
        waiter,
        page: reference,
        address: page.observed_address.unwrap(),
        target: page.target.clone().unwrap(),
        candidates: vec![PageWaitWriterRequest {
            parent,
            key: candidate.key,
            statement_identity: candidate.statement_identity.unwrap(),
        }],
    };
    assert!(focus.is_valid());
    focus
}
