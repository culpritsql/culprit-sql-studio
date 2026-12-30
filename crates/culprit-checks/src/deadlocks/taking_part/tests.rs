use super::*;
use crate::{blocking::made_up_engine::event_receipt, test_grammar::STATEMENT_GRAMMAR};
use culprit_check_kit::test_support::profile::{ID, PROFILE};
use culprit_model::{Profile, QueryHash, Roster, plan::deadlock::redact_processes_and_resources_in};

const AT: Option<&str> = Some("2026-10-11T11:00:00Z");

fn process(id: &str, statement: Option<&str>) -> DeadlockProcess {
    DeadlockProcess {
        id: format!("process{id}"),
        session: Some(id.into()),
        statement: statement.map(Into::into),
        login: Some(format!("login{id}").into()),
        database: Some("shop".into()),
        ..Default::default()
    }
}

/// As different as the sessions.
fn hash(session: &str) -> String {
    format!("{session:0>16}")
}

fn lock(process: &str, mode: Option<&str>) -> LockHolder {
    LockHolder { process: format!("process{process}"), mode: mode.map(Into::into) }
}

/// `waiter` wanted what `holder` had.
fn wanted(table: &str, waiter: &str, holder: &str) -> DeadlockResource {
    DeadlockResource {
        id: format!("lock-{table}"),
        kind: "keylock".into(),
        object: Some(table.into()),
        index: Some("by_id".into()),
        holders: vec![lock(holder, Some("X"))],
        waiters: vec![lock(waiter, Some("U"))],
    }
}

fn two_updates(at: Option<&str>) -> Deadlock {
    let mut victim = process("62", Some("UPDATE shop.orders SET state = 1"));
    victim.victim = true;
    let processes = vec![process("61", None), victim];
    let resources = vec![wanted("shop.orders", "62", "61"), wanted("shop.items", "61", "62")];
    Deadlock::new("fixture", at.map(Into::into), processes, resources)
}

/// The made-up engine, with a grammar that knows an UPDATE. Without one, a whole statement is masked.
fn engine() -> Engine {
    static KNOWS_UPDATES: Profile = Profile { grammar: &STATEMENT_GRAMMAR, ..PROFILE };
    Roster::new([&KNOWS_UPDATES], &[]).unwrap().require(&ID).unwrap()
}

/// At least so many bytes long. Its names are short, because a very long one is masked.
fn long_update(table: &str, bytes: usize) -> String {
    let column = "amount_of_the_item + ";
    format!("UPDATE {table} SET state = {}id", column.repeat(bytes.div_ceil(column.len())))
}

fn of(graph: &Deadlock) -> DerivedParticipants {
    let taken = taking_part([graph], engine(), &event_receipt()).unwrap();
    assert!(taken.is_valid());
    taken
}

fn edges(taken: &DerivedParticipants) -> Vec<(&str, Option<&str>)> {
    taken.edges.iter().map(|edge| (edge.waiter.as_str(), edge.blocker_id())).collect()
}

#[test]
fn both_sessions_and_both_locks_are_named_and_nobody_is_the_head() {
    let taken = of(&two_updates(AT));
    let [victim, other] = taken.entries.as_slice() else { panic!("two sessions") };
    assert_eq!((victim.id(), other.id()), ("62", "61"));
    assert!(victim.is(Role::Ended) && !other.is(Role::Ended));
    assert!(taken.entries.iter().all(|one| !one.is(Role::Affected)), "each of them had a part");
    assert!(taken.entries.iter().all(|one| one.is(Role::IntermediateBlocker) && !one.is(Role::HeadBlocker)));
    assert!(matches!(victim.statements.as_slice(), [DerivedParticipantStatement::Suffered { .. }]));
    assert_eq!(other.client.as_ref().unwrap().user.as_deref(), Some("login61"));
    assert_eq!(other.sightings[0].database.as_deref(), Some("shop"));
    assert_eq!(edges(&taken), [("62", Some("61")), ("61", Some("62"))]);
    let edge = &taken.edges[0];
    assert_eq!((edge.mode.as_deref(), edge.held_mode.as_deref()), (Some("U"), Some("X")));
    assert_eq!((edge.object.as_deref(), edge.index.as_deref()), (Some("shop.orders"), Some("by_id")));
    let place = |edge: &DerivedWaitEdge| match &edge.resource {
        Some(DerivedWaitResource::GraphLock { lock, place }) => (lock.clone(), *place),
        other => panic!("{other:?}"),
    };
    assert_eq!(taken.edges.iter().map(place).collect::<Vec<_>>(), [("keylock".into(), 1), ("keylock".into(), 2)]);
    assert_eq!(edge.basis, DerivedWaitBasis::DeadlockReport);
}

/// PostgreSQL's log has only the statement of the session that it rolled back.
#[test]
fn a_session_without_its_statement_takes_part_and_a_missing_lock_mode_stays_unknown() {
    let mut graph = two_updates(AT);
    graph.resources[0].holders[0].mode = None;
    let taken = of(&graph);
    assert!(taken.get("61").unwrap().statements.is_empty());
    let edge = &taken.edges[0];
    assert_eq!((edge.held_mode.as_deref(), edge.basis), (None, DerivedWaitBasis::DeadlockReport));
}

/// The statement that waited isn't the one that took the lock.
#[test]
fn the_statement_of_the_other_session_is_only_what_it_ran_then() {
    let mut graph = two_updates(AT);
    graph.processes[0].statement = Some("UPDATE shop.items SET state = 1".into());
    let taken = of(&graph);
    let statements = &taken.get("61").unwrap().statements;
    assert!(matches!(statements.as_slice(), [DerivedParticipantStatement::Current { .. }]));
}

#[test]
fn the_processes_of_one_parallel_query_are_one_session_that_held_up_nobody_else() {
    let mut graph = two_updates(AT);
    for process in &mut graph.processes {
        process.session = Some("70".into());
    }
    let taken = of(&graph);
    let [only] = taken.entries.as_slice() else { panic!("one session") };
    assert_eq!((only.id(), only.all_roles()), ("70", [Role::Ended].into()));
    assert_eq!((only.statements.len(), edges(&taken).len(), taken.omitted_edges), (1, 0, 0));
}

#[test]
fn a_deadlock_at_an_unknown_time_names_the_sessions_and_says_that_waits_are_missing() {
    let taken = of(&two_updates(None));
    assert_eq!((taken.entries.len(), taken.edges.len(), taken.omitted_edges), (2, 0, 2));
    assert!(taken.entries.iter().all(|one| one.sightings.is_empty() && !one.evidence.is_empty()));
}

#[test]
fn a_lock_of_a_process_that_the_server_does_not_describe_is_counted() {
    let mut graph = two_updates(AT);
    graph.resources.push(wanted("shop.items", "61", "99"));
    let taken = of(&graph);
    assert_eq!((taken.entries.len(), taken.edges.len(), taken.omitted_edges), (2, 2, 1));
}

#[test]
fn a_large_deadlock_keeps_the_victim_and_counts_the_rest() {
    let mut graph = two_updates(AT);
    graph.processes = (100..150).map(|id| process(&id.to_string(), None)).collect();
    graph.processes[49].victim = true;
    graph.resources = vec![wanted("shop.orders", "149", "100"), wanted("shop.items", "100", "148")];
    let taken = of(&graph);
    assert_eq!(taken.entries[0].id(), "149");
    assert_eq!((taken.entries.len(), taken.omitted_entries), (32, 18));
    assert_eq!((edges(&taken).as_slice(), taken.omitted_edges), ([("149", Some("100"))].as_slice(), 1));
}

fn sql_of(taken: &DerivedParticipants, session: &str) -> DerivedStatement {
    let [statement] = taken.get(session).unwrap().statements.as_slice() else { panic!("one statement") };
    statement.statement().clone()
}

#[test]
fn both_sessions_and_both_locks_stay_however_long_the_statements_are() {
    let mut graph = two_updates(AT);
    // Each of them fits alone, and both together don't. One of 100,000 bytes fits nowhere.
    for (own, other) in [(65_000, 65_000), (100_000, 100_000), (100_000, 10)] {
        graph.processes[0].statement = Some(long_update("shop.items", own));
        graph.processes[1].statement = Some(long_update("shop.orders", other));
        for process in &mut graph.processes {
            process.query_hash = process.session.as_deref().and_then(|session| QueryHash::read(&hash(session)));
        }
        let taken = of(&graph);
        assert_eq!((taken.entries.len(), taken.edges.len(), taken.omitted_entries), (2, 2, 0));
        assert!(taken.shortens_texts, "{own} {other}");
        for (session, table) in [("61", "shop.items"), ("62", "shop.orders")] {
            let statement = sql_of(&taken, session);
            assert!(statement.sql.shown_text().unwrap().contains(table));
            assert_eq!(statement.query_hash, Some(hash(session)), "it finds the rest");
        }
    }
    let short = of(&two_updates(AT));
    assert!(!short.shortens_texts && sql_of(&short, "62").sql.whole_text().is_some());
}

/// The values are hidden when the graph is saved. The case is made from what was saved.
#[test]
fn a_statement_that_is_too_long_to_be_masked_shows_its_beginning_and_says_so() {
    let mut graph = two_updates(AT);
    let update = format!("UPDATE shop.items SET state = 1 WHERE id IN ({}1)", "1, ".repeat(33_000));
    graph.processes[0].statement = Some(update);
    redact_processes_and_resources_in(&mut graph.processes, &mut graph.resources, engine().spec());
    let saved = graph.processes.clone();
    redact_processes_and_resources_in(&mut graph.processes, &mut graph.resources, engine().spec());
    assert_eq!(graph.processes, saved);
    assert_eq!([&saved[0], &saved[1]].map(|process| process.statement_is_cut), [true, false]);
    let sql = sql_of(&of(&graph), "61").sql;
    assert!(sql.is_cut() && sql.shown_text().unwrap().starts_with("UPDATE shop.items SET state = ? WHERE id IN (?, ?"));
}

/// Azure SQL Database often names the statement only by its hash. The batch around it isn't shown as the statement.
#[test]
fn a_statement_without_a_text_of_its_own_shows_the_batch_and_keeps_its_hash() {
    let mut graph = two_updates(AT);
    let batch = "SET NOCOUNT ON; UPDATE shop.items SET state = 1";
    graph.processes[0].statement = Some(batch.into());
    graph.processes[0].is_only_batch = true;
    graph.processes[0].query_hash = QueryHash::read(&hash("61"));
    graph.processes[1].statement = None;
    graph.processes[1].query_hash = QueryHash::read(&hash("62"));
    let taken = of(&graph);
    let (sent, nameless) = (sql_of(&taken, "61"), sql_of(&taken, "62"));
    assert!(!sent.sql.is_available() && !nameless.sql.is_available());
    let shown = sent.code.as_ref().and_then(RequestCode::batch).unwrap();
    assert_eq!(shown, &DefinitionPayload::sql_with_grammar(batch, engine().grammar()));
    assert!(shown.whole_text().unwrap().ends_with("; UPDATE shop.items SET state = ?"));
    assert_eq!([&sent.query_hash, &nameless.query_hash], [&Some(hash("61")), &Some(hash("62"))]);
    assert!(sent.is_known() && nameless.is_known() && nameless.code.is_none());
}
