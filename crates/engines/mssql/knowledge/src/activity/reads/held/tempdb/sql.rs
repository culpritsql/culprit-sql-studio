use super::super::IdentityDetail;
use super::super::sql::{FRAME_CLOCK, request_columns, request_frame_without_tempdb};
use crate::activity::reads::page_server_reads::Availability;

/// So many tasks as they come. It names nobody first, because that needs a sort, and a sort can need space in tempdb.
pub fn observation(identity: IdentityDetail, availability: Availability) -> String {
    tasks(identity, availability, "")
}

/// Only the tasks that hold at least `@P2` pages. A cut list can have left them out.
pub fn with_much_space(identity: IdentityDetail, availability: Availability) -> String {
    let holds = "\n  AND su.user_objects_alloc_page_count-su.user_objects_dealloc_page_count
   +su.internal_objects_alloc_page_count-su.internal_objects_dealloc_page_count>=@P2";
    tasks(identity, availability, holds)
}

fn tasks(identity: IdentityDetail, availability: Availability, wanted: &str) -> String {
    let columns = request_columns(availability);
    let rows = format!(
        r#"SELECT {columns},
 CASE WHEN r.request_id IS NULL THEN 1 ELSE 0 END AS no_current_request,
 CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis,
 su.session_id AS task_session_id,su.request_id AS task_request_id,su.exec_context_id AS task_execution_context_id,
 su.database_id AS task_database_id,
 su.user_objects_alloc_page_count AS user_allocated_pages,su.user_objects_dealloc_page_count AS user_deallocated_pages,
 su.internal_objects_alloc_page_count AS internal_allocated_pages,su.internal_objects_dealloc_page_count AS internal_deallocated_pages
 FROM sys.dm_db_task_space_usage su
 LEFT JOIN sys.dm_exec_requests r ON r.session_id=su.session_id AND r.request_id=su.request_id
 LEFT JOIN sys.dm_exec_sessions s ON s.session_id=su.session_id
 LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id
 WHERE su.session_id>0 AND su.session_id<>@@SPID
  AND (s.is_user_process=1 OR s.session_id IS NULL)
  AND (r.database_id=DB_ID() OR NULLIF(r.database_id,0) IS NULL){wanted}"#
    );
    // Unsorted native task counters only: no session totals, net sums, SQL text, plans or task-address joins.
    // TOP limits returned records; native DMV traversal/join cost remains subject to separate qualification.
    // It says who fills tempdb, so it has to answer when no page is left there.
    format!("{FRAME_CLOCK}{}", request_frame_without_tempdb(&rows, identity, ""))
}
