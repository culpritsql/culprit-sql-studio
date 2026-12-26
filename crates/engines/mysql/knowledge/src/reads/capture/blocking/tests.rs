//! Session 1 waits for session 2. Both are read twice, before and after their locks.
use super::*;
use crate::reads::{
    native::activity::test_support::{metadata, row, row_with},
    testing::{Read, complete},
};
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::{SourcePartition, activity::PreviousRequest};

pub(in crate::reads::capture) fn waiter() -> Rec {
    let sql = "SELECT id FROM shop.items WHERE id=42";
    let blocked = [("state", "Waiting for table metadata lock".into()), ("seconds", 40u64.into())];
    row_with(1, "Query", true, &blocked).with_fields(&[
        ("info", Value::Null),
        ("sql_text", sql.into()),
        ("sql_text_bytes", (sql.len() as u64).into()),
    ])
}

pub(in crate::reads::capture) fn edge() -> Rec {
    Rec::from_values(vec![
        ("session", 1u64.into()),
        ("blocking", 2u64.into()),
        ("mode", "EXCLUSIVE".into()),
        ("resource", "METADATA".into()),
        ("object", "shop.items".into()),
        ("index_name", Value::Null),
        ("native_lock_id", Value::Null),
        ("native_engine", Value::Null),
        ("requesting_native_thread", 101u64.into()),
        ("blocking_native_thread", 102u64.into()),
    ])
}

fn running(event: u64, sql: &str) -> Rec {
    row_with(2, "Query", true, &[("event_id", event.into())])
        .with_fields(&[("sql_text", sql.into()), ("sql_text_bytes", (sql.len() as u64).into())])
}

fn read(root: Rec, metadata_locks: bool, replies: Vec<Vec<Rec>>) -> Result<Vec<MysqlActivityPoint>> {
    let meta = metadata();
    let waiting = native::activity::decode(&root, "shop", true).unwrap().unwrap();
    let origin = RequestOrigin {
        target: &meta.connection.database.clone().into(),
        partition: &SourcePartition::Target,
        database_writable: Some(true),
        observed_at: &meta.connection.at,
        actor: &waiting.key,
        statement_identity: waiting.statement_identity.as_ref(),
        code: None,
    };
    let mut reader = Read::with([vec![root]].into_iter().chain(replies).map(Ok).collect());
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    let budget = bounded_budget(&CollectionBudget::default());
    let seen = complete(observe(&mut reader, &meta, origin, &budget, grammar, metadata_locks))?;
    assert!(reader.replies.is_empty());
    Ok(seen.frame.rows)
}

fn sql(text: &DefinitionPayload) -> Option<&str> {
    match text {
        DefinitionPayload::Available { text, .. } => Some(text),
        DefinitionPayload::Unavailable { .. } => None,
    }
}

/// A statement that began after the locks were read can't have taken them.
#[test]
fn a_blocker_shows_what_it_ran_only_if_it_still_runs_it() {
    let blocker = |first: Rec, last: Rec| {
        let participants = |blocker| vec![waiter(), blocker];
        let edges = || [vec![], vec![edge()]];
        let mut replies = Vec::from(edges());
        replies.push(participants(first));
        replies.extend(edges());
        replies.push(participants(last));
        let rows = read(waiter(), true, replies).unwrap();
        let [waiting, blocker] = <[MysqlActivityPoint; 2]>::try_from(rows).unwrap();
        assert!(sql(&waiting.statement).unwrap().starts_with("SELECT id FROM shop.items"));
        assert_eq!(blocker.key.session.id, "2");
        blocker
    };
    let delete = || running(3, "DELETE FROM shop.items");
    let still = blocker(delete(), delete());
    assert_eq!(sql(&still.statement), Some("DELETE FROM shop.items"));
    assert!(still.previous.is_none());
    let next = blocker(delete(), running(4, "DELETE FROM shop.orders"));
    assert_eq!(sql(&next.statement), None);

    // Its last statement is a trace of the transaction that still holds the lock.
    let last = "UPDATE shop.items SET price = 2";
    let idle = || {
        row(2, "Sleep", false)
            .with_fields(&[("previous_text", last.into()), ("previous_text_bytes", (last.len() as u64).into())])
    };
    let idle = blocker(idle(), idle());
    assert!(sql(&idle.statement).is_none());
    let Some(PreviousRequest::Statement { text }) = &idle.previous else { panic!("the server names it") };
    assert!(sql(text).unwrap().starts_with("UPDATE shop.items SET price"));
}

/// MariaDB doesn't record these locks by default, and InnoDB says without that record who holds a row.
#[test]
fn only_a_wait_for_a_metadata_lock_needs_the_servers_record_of_them() {
    let without_record = |root: Rec| {
        let participants = || vec![root.with_fields(&[])];
        read(root.with_fields(&[]), false, vec![vec![], participants(), vec![], participants()])
    };
    let updating = waiter().with_fields(&[("state", "updating".into())]);
    assert_eq!(without_record(updating).unwrap().len(), 1);
    let refused = read(waiter(), false, vec![]).unwrap_err();
    assert_eq!(refused.to_string(), without_metadata_locks().to_string());
}
