//! One moment of the workers of a server, with the tasks, waits and requests that explain a queue.
use super::request_memory::context;
use crate::{
    activity::MssqlActivityPoint,
    request_work::{
        task_space::{TaskRequestCheck, TaskRequestState},
        workers::{
            MssqlWorkerBinding, MssqlWorkerRequest, MssqlWorkerStarvationPoint, MssqlWorkerTask,
            WorkerRequestObservation,
        },
    },
};
use culprit_model::{Counter, NativeIdentity};
use culprit_protocol::{NativeReadContext, SourcePartition};
use serde::de::DeserializeOwned;
use serde_json::json;

fn read() -> NativeReadContext {
    NativeReadContext {
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        ..context()
    }
}

/// A running request that waits for nothing.
pub fn request<Request: DeserializeOwned>(session: &str) -> Request {
    serde_json::from_value(json!({
        "key": {
            "session": { "id": session, "generation": "2020-01-01T07:00:00.1533333" },
            "request": { "id": "0", "generation": "request-1" }
        },
        "blocking_status": "known", "idle": false, "scope": "request-database", "state": "running", "database": "db",
        "open_transactions": 0, "session_counters": {}, "request_counters": {},
        "statement_identity": NativeIdentity::new("native-statement"),
        "statement": { "state": "unavailable", "reason": "not-collected" }
    }))
    .unwrap()
}

/// The request was there, with the same statement, before and after its tasks were read.
pub fn checked<Request>(observation: Request) -> MssqlWorkerRequest<Request> {
    let check = |at: &str| Some(TaskRequestCheck { observed_at: at.into(), state: TaskRequestState::SameStatement });
    MssqlWorkerRequest {
        observation,
        before_check: check("2020-01-01T12:00:00.6Z"),
        after_check: check("2020-01-01T12:00:00.8Z"),
    }
}

/// Session 42 holds one parallel worker on a scheduler where one task waits for a worker.
pub fn point<Request: WorkerRequestObservation + DeserializeOwned>() -> MssqlWorkerStarvationPoint<Request> {
    let context = read();
    let SourcePartition::InstanceLocal { member: Some(worker_scope), .. } = context.partition.clone() else {
        unreachable!("the read names its server")
    };
    let request: Request = request("42");
    let task = MssqlWorkerTask {
        address: "0000000000000001".into(),
        state: "RUNNING".into(),
        scheduler_id: Some(0),
        parent_node_id: Some(0),
        scheduler_work_queue_count: Some(Counter::new(1)),
        session_id: Some(42),
        request_id: Some(0),
        execution_context_id: Some(1),
        request: Some(request.key().clone()),
        wait: None,
        worker: Some(MssqlWorkerBinding {
            address: "0000000000000002".into(),
            task_address: Some("0000000000000001".into()),
            created_ms_ticks: Some("1".into()),
            task_bound_ms_ticks: Some("2".into()),
            state: Some("RUNNING".into()),
            is_preemptive: Some(false),
        }),
    };
    MssqlWorkerStarvationPoint {
        context,
        worker_scope,
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        tasks: vec![task],
        threadpool_waits: vec![],
        requests: vec![checked(request)],
        tasks_limited: false,
        waits_limited: false,
        partly_visible: false,
    }
}

pub fn native_point() -> MssqlWorkerStarvationPoint<MssqlActivityPoint> {
    point()
}
