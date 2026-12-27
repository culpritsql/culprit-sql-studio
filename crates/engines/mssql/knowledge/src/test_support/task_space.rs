//! A task that has kept space in tempdb.
use super::{statement, workers};
use crate::request_work::{
    original::REQUEST_PLAN,
    task_space::{TaskRequestCheck, TaskRequestState, TaskSpaceIdentity, TaskSpaceObservation},
};
use culprit_model::{Counter, plan::DefinitionPayload};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

const GIBIBYTE: u64 = 1 << 30;

/// The request of session 42 ran the same statement before and after the server counted, with as many gibibytes for each
/// kind of object. The row names the statement only because its text could be read.
pub fn keeping<Request: Serialize + DeserializeOwned>(user: u64, internal: u64) -> TaskSpaceObservation<Request> {
    let mut request = serde_json::to_value(workers::request::<serde_json::Value>("42")).unwrap();
    request["statement_identity"] = json!(statement::identity(0));
    request["statement"] = json!(DefinitionPayload::from_redacted_text("SELECT id FROM dbo.items ORDER BY id".into()));
    let check = |at: &str| Some(TaskRequestCheck { observed_at: at.into(), state: TaskRequestState::SameStatement });
    let pages = |gibibytes: u64| Some(Counter::new(gibibytes * GIBIBYTE / 8192 + 5));
    TaskSpaceObservation {
        source: crate::read_sources::activity::TASK_SPACE.id.into(),
        observed_at: "2020-01-01T12:00:02.4Z".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "1".into() },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: pages(user),
        user_deallocated_pages: Some(Counter::new(5)),
        internal_allocated_pages: pages(internal),
        internal_deallocated_pages: Some(Counter::new(5)),
        request: Some(serde_json::from_value(request).unwrap()),
        before_check: check("2020-01-01T12:00:02.3Z"),
        after_check: check("2020-01-01T12:00:02.7Z"),
        statement_identity: Some(statement::identity(0)),
        plan_identity: Some(statement::plan("01").identity(REQUEST_PLAN)),
    }
}
