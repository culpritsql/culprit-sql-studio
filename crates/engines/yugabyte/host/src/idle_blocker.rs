//! A session that holds a lock without running anything, as the poll of one YugabyteDB node saw it.
use super::focus_fixture::{AT, BACKEND, NODE, REQUEST, row};
use culprit_checks::blocking::from_activity;
use culprit_model::{
    Counter, SharedResourceIdentity, SharedResourceKind, identity::NativeIdentity, plan::DefinitionPayload,
};
use culprit_portable_roster::{builtin_roster, engine_ids::YUGABYTE};
use culprit_protocol::{
    ActivityWaitOwner, NativeReadContext, SessionStatementContext, SourcePartition,
    activity::{ActivityIndex, ActivityWait},
};
use culprit_yugabyte_knowledge::activity::local;

fn member() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: YUGABYTE,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("fixture cluster"),
        native: NativeIdentity::new(NODE),
    }
}

#[tokio::test]
async fn an_idle_blocker_shows_what_it_ran_last_as_that_and_never_as_what_it_runs() {
    let session = |pid, state, last: Option<&str>| {
        let bytes = last.map(|text| text.len().to_string());
        row(&[
            ("observed_at", Some(AT)),
            ("pid", Some(pid)),
            ("backend_type", Some("client backend")),
            ("backend_start", Some(BACKEND)),
            ("query_start", Some(REQUEST)),
            ("transaction_start", Some(REQUEST)),
            ("database_oid", Some("16384")),
            ("database", Some("shop")),
            ("state", Some(state)),
            ("last_statement", last),
            ("last_statement_bytes", bytes.as_deref()),
            ("last_statement_cut", bytes.as_ref().map(|_| "false")),
        ])
    };
    let poll = vec![
        session("42", "active", None),
        session("43", "idle in transaction", Some("UPDATE orders SET total = 0 WHERE id = 7")),
    ];
    let read = local::acquire("16384", NODE, 500, |_| std::future::ready(Ok(poll))).await.unwrap();
    let mut sessions: Vec<_> = read.rows.into_iter().flatten().collect();
    let [waiter, holder] = sessions.as_mut_slice() else { panic!("both sessions are visible") };
    assert!(holder.idle && !holder.statement.is_available() && waiter.previous.is_none());
    let last = holder.previous.as_ref().and_then(|previous| previous.text()).unwrap();
    let DefinitionPayload::Available { text, .. } = last else { panic!("{last:?}") };
    assert_eq!(text, "UPDATE orders SET total = ? WHERE id = ?");

    let key = &holder.key.session;
    waiter.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("RPCWait: TableWrite".into()),
        elapsed_ms: Some(Counter::new(2000)),
        owners: vec![ActivityWaitOwner::Session { id: key.id.clone(), generation: Some(key.generation.clone()) }],
        resources: None,
    });
    let context = NativeReadContext {
        target: super::focus_fixture::original_source().target,
        partition: SourcePartition::InstanceLocal { member: Some(member()), epoch: Some("node started".into()) },
        observed_from: read.at.clone(),
        observed_until: read.at.clone(),
        database_writable: None,
    };
    let index = ActivityIndex::new(&sessions).unwrap();
    let spec = builtin_roster().require(&YUGABYTE).unwrap().spec();
    let blocking = from_activity(&index, &context, spec).unwrap().unwrap();
    let head = blocking.chains[0].tree.context.as_ref().unwrap();
    assert_eq!(head.id, format!("{NODE}/43"));
    assert_eq!(head.sql.as_deref(), Some("UPDATE orders SET total = ? WHERE id = ?"));
    assert_eq!(head.sql_context, Some(SessionStatementContext::PreviousStatement));
}
