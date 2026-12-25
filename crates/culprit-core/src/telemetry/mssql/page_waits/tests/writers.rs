use super::{fixtures, shared_target};
use crate::{
    facts::mssql::bind_activity_point,
    telemetry::{
        ActivityFrameEvidence, ActivityObservation, ActivitySessionContext, ActivityWaitFocus, CollectionDescription,
        ExportedRecord, NativeDataset, PageWaitWriterFocus, PageWaitWriterObservation, SnapshotDataset,
        SourceObservation, StateSnapshotDescription, TelemetryRecord,
    },
};
use culprit_model::{CaptureIdentity, SourceContinuity, StateSourceCoverage, identity::SessionLifecycle};
use culprit_mssql::request_work::page_waits::{MssqlPageTaskWait, PageTargetScope};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{NativeReadContext, NativeRecordIdentity, activity::ActivityRequestFocus};

/// The same request under the host's session and lock types.
pub(in crate::telemetry::mssql::page_waits) fn bind_participant(
    focus: ActivityRequestFocus<culprit_mssql::activity::MssqlActivityPoint>,
) -> ActivityRequestFocus<ActivityObservation> {
    ActivityRequestFocus {
        parent: focus.parent,
        target: focus.target,
        partition: focus.partition,
        database_writable: focus.database_writable,
        source: focus.source,
        epoch: focus.epoch,
        original_observed_at: focus.original_observed_at,
        original: bind_activity_point(focus.original),
        statement_identity: focus.statement_identity,
    }
}

pub(in crate::telemetry::mssql::page_waits) fn fixture()
-> (PageWaitWriterFocus, NativeReadContext, PageWaitWriterObservation) {
    let (focus, context, observation) = fixtures::writer();
    let focus = PageWaitWriterFocus {
        waiter: ActivityWaitFocus {
            participant: bind_participant(focus.waiter.participant),
            resource: focus.waiter.resource,
        },
        page: focus.page,
        address: focus.address,
        target: focus.target,
        candidates: focus.candidates,
    };
    (focus, context, observation.map_requests(bind_activity_point))
}

#[test]
fn writer_session_authority_requires_both_waiter_and_every_candidate_generation() {
    use crate::telemetry::activity_frame::tests as frames;

    for selected in [0, 1] {
        for lifecycle in [SessionLifecycle::Unknown, SessionLifecycle::Connecting, SessionLifecycle::PoolResetPrelogin]
        {
            let (mut focus, _, observation) = fixture();
            let mut rows =
                vec![focus.waiter.participant.original.clone(), observation.candidates[0].request.clone().unwrap()];
            let mut peer = rows[selected].clone();
            peer.key.request.as_mut().unwrap().id = "1".into();
            peer.session_context = Some(Box::new(ActivitySessionContext {
                lifecycle,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: None,
            }));
            rows.push(peer);
            let original = &focus.waiter.participant;
            let mut source = frames::source(rows.len());
            source.target = original.target.clone();
            source.partition = original.partition.clone();
            source.source = original.source.clone();
            let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation
            else {
                panic!("Activity")
            };
            native.epoch = Some(original.epoch.clone());
            native.database_writable = original.database_writable;
            native.at = original.original_observed_at.clone();
            native.observed_from = native.at.clone();
            native.observed_until = native.at.clone();
            native.coverage = StateSourceCoverage::collected(source.source.clone(), rows.len() as u32);
            let refs = frames::references(&source, &rows);
            focus.waiter.participant.parent = refs[0].clone();
            focus.candidates[0].parent = refs[1].clone();
            let borrowed = frames::borrowed(&rows, &refs);
            let frame = ActivityFrameEvidence::new(&source, &borrowed, true).unwrap();
            assert!(focus.is_valid());
            assert!(focus.waiter.participant.matches_parent(&source, &rows[0], &refs[0]));
            assert_eq!(frame.rows().count(), 3, "the conflicting canonical peer is never discarded");
            assert_eq!(focus.matches_activity_frame(&frame), lifecycle == SessionLifecycle::Unknown);
        }
    }
}

#[test]
fn a_shared_page_keeps_its_independent_capture_scope_after_database_lookup_is_refused() {
    let roster = culprit_portable_roster::builtin_roster();
    let (_, _, row) = fixture();
    let mut page = *row.page.unwrap();
    page.target =
        Some(Box::new(shared_target(page.target.as_ref().unwrap(), &page.observed_from, &page.observed_until)));
    let PageTargetScope::SharedResource { context } = &page.target.as_ref().unwrap().scope else { panic!() };
    let source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: "independent-shared-page-recipe".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(page.source.clone(), 1, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                database_writable: None,
                original_activity: None,
            }),
        ),
    };
    assert!(page.fits_database_capture("sample"));
    assert!(!page.fits_database_lookup("sample"));
    assert!(crate::telemetry::page_wait_fits_source(&page, &source));
    let record = TelemetryRecord::Operational(crate::Observation::sample(
        page.source.clone(),
        page.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(
            page,
        )))),
    ));
    let capture = CaptureIdentity { observation_id: "independently-qualified-shared-page".into(), revision: None };
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            record,
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
}

#[test]
fn a_parallel_task_page_cannot_be_reconstructed_as_a_coordinator_writer_question() {
    let (mut focus, context, row) = fixture();
    let mut page = *row.page.unwrap();
    page.resource.native.qualifiers.insert("source".into(), "sys.dm_os_waiting_tasks.resource_description".into());
    page.request.wait.as_mut().unwrap().identified_resources = vec![page.resource.clone()];
    focus.waiter.resource = page.resource.clone();
    focus.waiter.participant.original = page.request.clone();
    let source = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: page.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: page.observed_from.clone(),
                observed_until: page.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(page.source.clone(), 1, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                database_writable: context.database_writable,
                original_activity: None,
            }),
        ),
    };
    focus.page.source_scope_id = source.captured_range().unwrap().scope_id;
    focus.page.native_key = NativeRecordIdentity::Operational { source: page.source.clone(), key: page.key().unwrap() };
    assert!(focus.matches_page(&source, &page, &focus.page));
    page.task_wait = Some(MssqlPageTaskWait {
        observed_at: page.observed_from.clone(),
        session_id: 42,
        request_id: 0,
        execution_context_id: 3,
        task_address: "00000000ABCDEF01".into(),
        wait_type: "PAGELATCH_EX".into(),
        wait_duration_ms: Some(culprit_model::Counter::new(1_000)),
        resource: page.resource.clone(),
        resource_address: None,
        blocking_task_address: None,
        blocking_session_id: Some(-5),
        blocking_execution_context_id: None,
    });
    assert!(page.is_valid());
    focus.page.native_key = NativeRecordIdentity::Operational { source: page.source.clone(), key: page.key().unwrap() };
    assert!(
        !focus.matches_page(&source, &page, &focus.page),
        "an independently identified parallel task is not the original coordinator question"
    );
}
