//! A parallel task waits for its own page, whatever its coordinator waits for.
use super::*;
use culprit_protocol::activity::ActivityWait;

fn task_observation() -> PageWaitObservation {
    let mut row = observation();
    let resource = ObservedWaitResource {
        kind: WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("5:1:42").qualified("source", "sys.dm_os_waiting_tasks.resource_description"),
    };
    row.task_wait = Some(MssqlPageTaskWait {
        observed_at: row.observed_from.clone(),
        session_id: row.request.key.session.id.parse().unwrap(),
        request_id: row.request.key.request.as_ref().unwrap().id.parse().unwrap(),
        execution_context_id: 3,
        task_address: "00000000ABCDEF01".into(),
        wait_type: "PAGELATCH_EX".into(),
        wait_duration_ms: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
        resource: resource.clone(),
        resource_address: Some("0000000000000000".into()),
        blocking_task_address: Some("00000000DEADBEEF".into()),
        blocking_session_id: Some(-4),
        blocking_execution_context_id: None,
    });
    row.resource = resource;
    row.request.wait = Some(ActivityWait {
        class: None,
        native_type: Some("CXCONSUMER".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1)),
        owners: vec![],
        resources: None,
        identified_resources: vec![],
    });
    row
}

#[test]
fn native_task_waits_keep_parallel_resource_duration_and_raw_owner_separate_from_the_coordinator() {
    let row = task_observation();
    assert!(row.is_valid());
    let native = row.observed_wait();
    assert_eq!(native.native_type, Some("PAGELATCH_EX"));
    assert_eq!(native.elapsed_ms, Some(culprit_model::Counter::new(9007199254740993)));
    assert_eq!(native.resource, &row.resource);
    assert_eq!(row.request.wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
    assert!(row.request.wait.as_ref().unwrap().owners.is_empty());
    let roundtrip: PageWaitObservation = serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
    assert_eq!(roundtrip, row);
    assert_eq!(roundtrip.task_wait.as_ref().unwrap().blocking_session_id, Some(-4));
    assert_eq!(roundtrip.task_wait.as_ref().unwrap().resource_address.as_deref(), Some("0000000000000000"));
}

#[test]
fn task_keys_distinguish_parallel_waiters_without_turning_time_counters_or_owner_fields_into_generations() {
    let row = task_observation();
    let key = row.key().unwrap();
    let mut updated = row.clone();
    let task = updated.task_wait.as_mut().unwrap();
    task.wait_duration_ms = Some(culprit_model::Counter::new(0));
    task.blocking_session_id = Some(74);
    task.blocking_task_address = None;
    updated.after_check.as_mut().unwrap().observed_at = "2026-11-13T10:00:00.75Z".into();
    assert!(updated.is_valid());
    assert_eq!(updated.key().unwrap(), key);
    updated.task_wait.as_mut().unwrap().execution_context_id += 1;
    assert_ne!(updated.key().unwrap(), key);
    updated = row.clone();
    updated.task_wait.as_mut().unwrap().task_address = "00000000ABCDEF02".into();
    assert_ne!(updated.key().unwrap(), key);
    updated = row.clone();
    updated.request.key.session.generation = "another-login".into();
    assert_ne!(updated.key().unwrap(), key);
    let mut snapshot = snapshot();
    snapshot.observations = vec![row.clone(), row];
    assert!(!snapshot.is_valid(), "identical task rows cannot be silently collapsed");
}

#[test]
fn task_tuple_clock_resource_and_native_address_must_bind_to_the_original_point() {
    for field in ["session", "request", "clock", "resource", "kind", "address", "source", "duration"] {
        let mut row = task_observation();
        let task = row.task_wait.as_mut().unwrap();
        match field {
            "session" => task.session_id += 1,
            "request" => task.request_id += 1,
            "clock" => task.observed_at = "2026-11-13T10:00:00.4Z".into(),
            "resource" => task.resource.native.id = "5:1:43".into(),
            "kind" => task.resource.kind = WaitResourceKind::PageIo,
            "address" => task.task_address = "0000000000000000".into(),
            "duration" => task.wait_duration_ms = Some(culprit_model::Counter::new(9_223_372_036_854_775_808)),
            _ => {
                task.resource.native.qualifiers.clear();
            }
        }
        assert!(!row.is_valid(), "{field}");
    }
}

#[test]
fn missing_changed_or_unverified_task_rechecks_cannot_authorize_current_statement_or_plan_links() {
    for relation in [PageWaitRelation::NoLongerObserved, PageWaitRelation::Different, PageWaitRelation::Unqualified] {
        let mut row = task_observation();
        row.after_check.as_mut().unwrap().wait = relation;
        assert!(!row.is_valid(), "a request that survives does not prove the original task survived");
        row.statement_identity = None;
        row.plan_identity = None;
        assert!(row.is_valid(), "the original task remains useful historical point evidence");
    }
}

#[test]
fn task_evidence_does_not_relax_the_foreign_database_or_shared_tempdb_header_guard() {
    let mut row = task_observation();
    row.request.scope = ActivityScopeBasis::OtherDatabase;
    assert!(!row.is_valid());
    row.target = None;
    row.resolution = PageWaitResolution::OutsideDatabase;
    assert!(row.is_valid(), "unmapped original wait survives without inventing shared target authority");
}

#[test]
fn a_look_at_one_waiter_takes_neither_its_parallel_tasks_nor_another_waiter() {
    use crate::{request_work::page_waits::focus::ActivityWaitFocusResult, test_support::page_waits::holder};
    use culprit_mssql_portable::reports::focus::FocusSourceState;
    use culprit_protocol::activity::ActivityWaitFocus;

    let (focus, context, observed) = holder();
    let mut page = *observed.page.unwrap();
    let resource = page.resource.clone();
    page.request.wait.as_mut().unwrap().identified_resources = vec![resource.clone()];
    let mut participant = focus.participant;
    participant.original.wait.as_mut().unwrap().identified_resources = vec![resource.clone()];
    let result = ActivityWaitFocusResult {
        focus: ActivityWaitFocus { participant, resource },
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        waiters: None,
    };
    assert!(page.is_valid() && !result.accepts_observation(&page), "a parallel task of the same request");
    page.task_wait = None;
    assert!(result.accepts_observation(&page));

    let mut another = page.clone();
    another.request.key.session.id = "43".into();
    assert!(another.is_valid() && !result.accepts_observation(&another));
    let mut earlier = page;
    earlier.observed_from = "2026-11-13T10:00:59Z".into();
    assert!(!result.accepts_observation(&earlier));
}

#[test]
fn the_tasks_of_a_request_are_asked_about_only_where_it_was_seen_at_work() {
    use crate::{
        activity::MssqlActivityPoint,
        request_work::participant::MssqlRequestFocus,
        test_support::page_waits::{identified_request, writer},
    };
    use culprit_protocol::{NativeReadContext, activity::ActivityRequestFocus};

    let (request, mut context) = (identified_request(), writer().1);
    (context.observed_from, context.observed_until) =
        (request.original_observed_at.clone(), request.original_observed_at.clone());
    let asked = |change: fn(&mut ActivityRequestFocus<MssqlActivityPoint>, &mut NativeReadContext)| {
        let (mut request, mut context) = (request.clone(), context.clone());
        change(&mut request, &mut context);
        assert!(request.is_valid() && context.is_valid());
        request.is_page_wait_tasks_focus(&context)
    };
    assert!(asked(|_, _| ()));
    assert!(
        !asked(|request, _| request.original.scope = ActivityScopeBasis::SessionDatabase),
        "only its session was there"
    );
    let without_role = asked(|request, context| {
        (request.database_writable, context.database_writable) = (None, None);
    });
    assert!(!without_role, "nobody knows which copy of the database it was");
}
