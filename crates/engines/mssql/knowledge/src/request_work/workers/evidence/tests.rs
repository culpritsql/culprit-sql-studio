//! Which workers count as assigned, to whom, and which requests a full worker queue holds up.
use super::{
    super::{MssqlWorkerWait, NativeWorkerStarvationPoint, WorkerReadScope},
    *,
};
use crate::{
    request_work::task_space::TaskRequestState,
    test_support::workers::{native_point as point, request},
};
use culprit_model::{Counter, UnplacedAnswer, UtcInstant, coverage::HiddenStart};
use culprit_protocol::{LocalResourceReadScope, SourcePartition, source_read::SameAs};

#[test]
fn native_task_rows_do_not_become_occupied_workers_without_reciprocal_generation_and_state_facts() {
    let original = point();
    assert!(original.is_valid());
    let evidence = WorkerStarvationEvidence::from_point(&original).unwrap();
    assert_eq!((evidence.observed_tasks, evidence.assigned_workers), (1, 1));
    assert_eq!(evidence.contributions[0].kind, WorkerContributionKind::AssignedParallelWorkers);
    for defect in ["no-worker", "one-way", "creation", "bound", "unknown-state", "pending"] {
        let mut point = original.clone();
        match defect {
            "no-worker" => point.tasks[0].worker = None,
            "one-way" => point.tasks[0].worker.as_mut().unwrap().task_address = Some("0000000000000009".into()),
            "creation" => point.tasks[0].worker.as_mut().unwrap().created_ms_ticks = None,
            "bound" => point.tasks[0].worker.as_mut().unwrap().task_bound_ms_ticks = None,
            "unknown-state" => point.tasks[0].worker.as_mut().unwrap().state = Some("FUTURE_NATIVE_STATE".into()),
            _ => point.tasks[0].state = "PENDING".into(),
        }
        assert!(point.is_valid());
        let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
        assert_eq!((evidence.observed_tasks, evidence.assigned_workers), (1, 0), "{defect}");
        assert!(evidence.contributions.is_empty(), "{defect}");
    }
}

#[test]
fn sessionless_threadpool_has_no_request_database_or_guessed_scheduler() {
    let mut point = point();
    point.tasks.clear();
    point.requests.clear();
    point.threadpool_waits.push(MssqlWorkerWait {
        task_address: "0000000000000003".into(),
        session_id: None,
        request_id: None,
        request: None,
        scheduler_id: None,
        parent_node_id: None,
        execution_context_id: None,
        native_type: "THREADPOOL".into(),
        elapsed_ms: Some(Counter::new(0)),
        blocking_task_address: None,
        blocking_session_id: None,
        blocking_execution_context_id: None,
    });
    assert!(point.is_valid());
    let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
    assert_eq!(evidence.unassigned_threadpool_waits, 1);
    assert!(evidence.affected_requests.is_empty());
    assert!(evidence.impacted_schedulers.is_empty());
    point.threadpool_waits[0].request = Some(request::<crate::activity::MssqlActivityPoint>("42").key);
    assert!(!point.is_valid(), "the route cannot supply a missing native actor");
}

#[test]
fn changed_or_missing_native_requests_withhold_query_contributions_without_erasing_raw_worker_assignment() {
    for state in [TaskRequestState::Changed, TaskRequestState::Missing, TaskRequestState::Unverified] {
        let mut point = point();
        point.requests[0].after_check.as_mut().unwrap().state = state;
        assert!(point.is_valid());
        let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
        assert_eq!(evidence.assigned_workers, 1);
        assert_eq!(evidence.unqualified_requests, 1);
        assert!(evidence.contributions.is_empty());
        assert!(evidence.blocking.is_empty());
    }
}

#[test]
fn native_member_epoch_role_clocks_and_contradictory_task_worker_rows_refuse_without_name_repair() {
    for defect in ["member", "unnamed-member", "clock", "duplicate-task", "duplicate-worker", "request", "scope"] {
        let mut point = point();
        match defect {
            "member" => point.worker_scope.native.id = "different-member".into(),
            "unnamed-member" => {
                let SourcePartition::InstanceLocal { member, .. } = &mut point.context.partition else { panic!() };
                *member = None;
            }
            "clock" => point.requests[0].after_check.as_mut().unwrap().observed_at = "2020-01-01T12:00:02Z".into(),
            "duplicate-task" => point.tasks.push(point.tasks[0].clone()),
            "duplicate-worker" => {
                let mut row = point.tasks[0].clone();
                row.address = "000000000000000A".into();
                row.worker.as_mut().unwrap().task_address = Some(row.address.clone());
                point.tasks.push(row);
            }
            "request" => point.tasks[0].request.as_mut().unwrap().session.generation = "borrowed-login".into(),
            _ => point.context.database_writable = None,
        }
        assert!(!point.is_valid(), "{defect}");
    }
}

/// Only the read of such a point can say since when its server has certainly been running.
#[test]
fn a_point_of_a_server_that_hides_its_start_is_no_answer_until_its_read_says_since_when_that_ran() {
    let mut point = point();
    let asked = WorkerReadScope::Local(LocalResourceReadScope::from_context(&point.context).unwrap());
    asked.check_answer(&point.context, None).unwrap();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut point.context.partition else { panic!() };
    *epoch = None;
    assert!(point.is_valid());
    assert!(asked.check_answer(&point.context, None).is_err(), "the question knows which run it is about");

    let place = LocalResourceReadScope::for_question(SameAs::Run, &point.context).unwrap();
    let asked = WorkerReadScope::Local(place);
    let start = |ran_since: Option<&str>| HiddenStart {
        answer: UnplacedAnswer::new("sqlserver_start_time", Some("Hyperscale")).needs("##MS_ServerStateReader##"),
        ran_since: ran_since.map(|at| UtcInstant::parse(at).unwrap()),
    };
    assert!(asked.check_answer(&point.context, None).is_err(), "nobody said that it hides its start");
    for (ran_since, counts) in
        [(None, false), (Some(point.context.observed_until.as_str()), false), (Some("2000-01-01T00:00:00Z"), true)]
    {
        assert_eq!(asked.check_answer(&point.context, Some(&start(ran_since))).is_ok(), counts, "{ran_since:?}");
    }
}

#[test]
fn native_signed_ticks_unknown_states_and_complete_original_point_roundtrip_without_counter_math() {
    let mut point = point();
    point.tasks[0].worker.as_mut().unwrap().created_ms_ticks = Some("-1".into());
    let bytes = serde_json::to_vec(&point).unwrap();
    let copy: NativeWorkerStarvationPoint = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(copy, point);
    assert!(copy.is_valid());
    let mut point = copy;
    point.tasks[0].scheduler_work_queue_count = Some(Counter::new(0));
    let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
    assert!(evidence.impacted_schedulers.is_empty());
    assert!(evidence.contributions.iter().all(|row| row.queue_scheduler_id.is_none()));
}

#[test]
fn native_nullable_worker_fields_remain_required_and_unknown_bindings_are_explicit() {
    let point = point();
    let mut value = serde_json::to_value(&point).unwrap();
    value["tasks"][0]["worker"]["task_bound_ms_ticks"] = serde_json::Value::Null;
    let unknown: NativeWorkerStarvationPoint = serde_json::from_value(value.clone()).unwrap();
    assert!(unknown.is_valid());
    let evidence = WorkerStarvationEvidence::from_point(&unknown).unwrap();
    assert_eq!(evidence.unverified_worker_bindings, 1);
    assert_eq!(evidence.assigned_workers, 0);
    value["tasks"][0]["worker"].as_object_mut().unwrap().remove("task_bound_ms_ticks");
    assert!(serde_json::from_value::<NativeWorkerStarvationPoint>(value).is_err());
}

#[test]
fn worker_contributions_require_the_admitted_engines_generation_authority() {
    let mut point = point();
    assert_eq!(WorkerStarvationEvidence::from_point(&point).unwrap().contributions.len(), 1);
    let request = &mut point.requests[0].observation;
    request.key.session.generation = "not-a-native-login".into();
    point.tasks[0].request = Some(request.key.clone());
    let evidence = WorkerStarvationEvidence::from_point(&point).unwrap();
    assert_eq!(evidence.assigned_workers, 1);
    assert_eq!(evidence.unqualified_requests, 1);
    assert!(evidence.contributions.is_empty());
    assert!(evidence.blocking.is_empty());
}

#[test]
fn conflicting_native_login_generations_cannot_share_worker_authority() {
    let mut point = point();
    let mut foreign = point.requests[0].clone();
    foreign.observation.key.session.generation = "2020-01-01T08:00:00.1533333".into();
    point.requests.push(foreign);
    assert!(WorkerStarvationEvidence::from_point(&point).is_err());
}
