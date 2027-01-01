use super::*;
use culprit_model::{ActivityKey, NativeActivityIdentity};
use culprit_protocol::activity::ActivityCounters;

fn thread(database: Option<&str>) -> MysqlSessionContext {
    MysqlSessionContext {
        default_database: database.map(str::to_owned),
        request_schema: Some("reports".into()),
        thread_type: Some("FOREGROUND".into()),
        thread_name: Some("thread/sql/one_connection".into()),
        last_statement_ms: None,
        unseen_owners: Default::default(),
        unnamed_waiters: None,
        waiters: None,
    }
}

/// The schema of a statement isn't the database that the session works in.
#[test]
fn a_client_is_grouped_by_its_default_database_and_a_replica_is_no_client() {
    let session = NativeActivityIdentity { id: "42".into(), generation: "1001".into() };
    let key = ActivityKey { session, request: None, transaction: None };
    let grouped = |native: &MysqlSessionContext, command: &str| {
        let row = SessionRow {
            key: &key,
            command: Some(command),
            client: None,
            counters: &ActivityCounters::default(),
            last_request_end_age_ms: None,
        };
        native.client(&row).and_then(|client| client.database.name().map(str::to_owned))
    };
    assert_eq!(grouped(&thread(Some("orders")), "Sleep").as_deref(), Some("orders"));
    assert_eq!(grouped(&thread(None), "Sleep"), None);
    assert_eq!(grouped(&thread(Some("orders")), "Binlog Dump"), None);
}
