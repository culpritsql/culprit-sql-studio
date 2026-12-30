use super::*;
use crate::row::{NativeRow, Val};
use crate::session::scripted::FakeRead;
use culprit_model::error::SourceRefusal;

/// OBJECT_NAME waits for an object that somebody is changing, and one of them would cost every lock of the list. SQL
/// Server lists all of its locks for each read of them.
#[test]
fn the_names_of_locks_never_wait_for_an_object_that_is_being_changed() {
    let sql = lock_waits_sql();
    let (guard, names) = sql.rsplit_once("END CATCH;").unwrap();
    assert!(guard.contains("SET LOCK_TIMEOUT 0;"), "{sql}");
    assert!(names.contains("CASE WHEN w.database_id=DB_ID() THEN (SELECT its_schema.name"), "{sql}");
    assert!(names.contains("WHEN w.resource='OBJECT' AND CHARINDEX(CONCAT(':',w.database_id,':',w.entity)"), "{sql}");
    assert_eq!(sql.matches("sys.dm_tran_locks").count(), 1);
}

/// The locks say themselves who waits for them. The view of the waiting tasks says it too, but it gets slow just when
/// hundreds of them wait.
#[test]
fn locks_are_listed_only_while_a_request_or_one_of_its_parallel_tasks_can_wait_for_one() {
    let sql = lock_waits_sql();
    let (condition, listed) = sql.split_once(" INSERT @waits SELECT request_session_id,request_mode").unwrap();
    assert!(
        condition.contains("=1 AND NOT EXISTS(SELECT 1 FROM sys.dm_exec_requests WHERE session_id<>@@SPID"),
        "{sql}"
    );
    assert!(condition.contains(&format!("IF ({SERVER_STATE})=1 AND ")), "only its own requests say nothing: {sql}");
    assert!(condition.contains(" SET @list='read';\nELSE\nBEGIN\n"), "nobody waits, and that is known: {sql}");
    assert!(condition.contains("(wait_type LIKE 'LCK[_]M%' OR wait_type LIKE 'CX%'))"), "{sql}");
    assert!(
        listed.contains("FROM sys.dm_tran_locks WHERE request_status<>N'GRANT' AND request_session_id<>@@SPID"),
        "{sql}"
    );
    assert!(!sql.contains("sys.dm_os_waiting_tasks"), "{sql}");
}

/// Live says that it doesn't know the locks. An empty list would say that nobody waits.
#[tokio::test]
async fn a_list_of_locks_that_was_not_read_is_not_an_empty_one() {
    let row = |list: &str, session: Val| {
        NativeRow::of(&[
            ("list", Val::Text(list.into())),
            ("cpu_ms", Val::Int(400)),
            ("session_id", session),
            ("mode", Val::Text("X".into())),
            ("resource", Val::Text("KEY".into())),
            ("object_name", Val::Null),
            ("index_name", Val::Null),
        ])
    };
    let read = async |rows| lock_waits(&mut FakeRead::new(vec![Ok(rows)])).await;
    assert!(read(vec![row("read", Val::Null)]).await.unwrap().waits.is_empty());
    let waiting = read(vec![row("read", Val::Text("61".into())), row("read", Val::Text("61".into()))]).await.unwrap();
    assert_eq!(waiting.cost.cpu_ms, Some(400), "Live rests for as long as that asks for");
    assert_eq!(waiting.waits.iter().map(|wait| wait.session.as_str()).collect::<Vec<_>>(), ["61"]);
    let refused = read(vec![row("refused", Val::Null)]).await.unwrap_err();
    let named = refused.diagnostic().unwrap().refusal.clone();
    assert_eq!(named, Some(SourceRefusal::missing_right(crate::rights::SERVER_STATE.named)));
    assert!(refused.hint.unwrap().contains("##MS_ServerStateReader##"), "the right in an elastic pool");
}
