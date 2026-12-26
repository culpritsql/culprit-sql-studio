//! A task that has kept space in tempdb.
use super::workers;
use crate::{
    plan_cache::runtime::CachedStatementLocator,
    request_work::{
        mssql_request_statement_identity,
        original::REQUEST_PLAN,
        task_space::{TaskRequestCheck, TaskRequestState, TaskSpaceIdentity, TaskSpaceObservation},
    },
    row::hex,
};
use culprit_model::{Counter, NativeIdentity};
use culprit_mssql_portable::Handle;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

const GIBIBYTE: u64 = 1 << 30;

fn statement() -> NativeIdentity {
    mssql_request_statement_identity(&hex(&[2; 32]), 0, -1, 7).unwrap()
}

/// The request of session 42 ran the same statement before and after the server counted, with as many gibibytes for each
/// kind of object.
pub fn keeping<Request: Serialize + DeserializeOwned>(user: u64, internal: u64) -> TaskSpaceObservation<Request> {
    let mut request = serde_json::to_value(workers::request::<serde_json::Value>("42")).unwrap();
    request["statement_identity"] = json!(statement());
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
        statement_identity: Some(statement()),
        plan_identity: Some(Handle::from(hex(&[1; 32])).identity(REQUEST_PLAN)),
    }
}

/// Where the plan cache has the statement of that task.
pub fn locator() -> CachedStatementLocator {
    let handle = |byte: u8| hex(&[byte; 32]).into();
    CachedStatementLocator {
        database_id: 7,
        plan_handle: handle(1),
        sql_handle: handle(2),
        statement_start_bytes: 0,
        statement_end_bytes: -1,
    }
}
