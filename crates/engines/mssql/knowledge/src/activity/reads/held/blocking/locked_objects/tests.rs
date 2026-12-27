use super::super::fixture::{asked, lookup_of, owner, reader, replies, waiter};
use super::super::metadata_locks::fixture as schema_locks;
use super::super::{BlockingRead, ChainEnd, RecordedWork};
use super::*;
use crate::activity::blocking::BlockingLookup;
use crate::activity::reads::held::telemetry::participants::{
    MAX_BLOCKING_READER_QUERIES, MAX_ENDED_WAIT_QUERIES, MAX_ROW_LOCK_QUERIES,
};
use crate::request_work::lock_proof::recorded::{recorded, row};
use crate::row::{Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::{Pinned, refusal};
use culprit_model::identity::FocusedRequestBinding::{Matched, ParticipantMissing};
use culprit_model::{Error, ErrorCode};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use serde_json::json;

const PROCEDURE: &str = "OBJECT: 5:245575913:0 ";

fn waiting(session: i64, blocker: i64, wait_type: &str, resource: &str) -> NativeRow {
    replace(
        &waiter(),
        &[
            ("session_id", Val::Int(session)),
            ("blocking_session_id", Val::Int(blocker)),
            ("wait_type", Val::Text(wait_type.into())),
            ("wait_resource", Val::Text(resource.into())),
        ],
    )
}

fn name(ordinal: i64, name: &str, index: Option<&str>, kind: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("name", Val::Text(name.into())),
        ("index_name", index.map_or(Val::Null, |index| Val::Text(index.into()))),
        ("type", Val::Text(kind.into())),
        ("read_at", Val::Text("2026-11-13T11:00:02.1234567Z".into())),
    ])
}

/// The whole follow-up, with a lock that the session at the end of the chain has in this mode.
async fn follow_up(
    sessions: Vec<NativeRow>,
    mode: &str,
    names: Vec<ReadResult<Vec<NativeRow>>>,
) -> (Result<BlockingRead>, u32) {
    let asked = asked(sessions.clone()).await;
    let lookup = BlockingLookup {
        ends: ChainEnd::all_in(&asked),
        locks: asked.iter().filter_map(WantedName::of).collect(),
        ..lookup_of(sessions[0].clone()).await
    };
    let mut line = recorded("8v");
    line["locks"][0]["owner_id"] = json!("123");
    line["locks"][0]["mode"] = json!(mode);
    let mut values = replies(vec![], false, false);
    values.push(Ok(vec![row(0, &line)]));
    values.extend(names);
    let mut current = reader(values, CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await;
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    (read, current.query_count())
}

fn about<'a>(read: &'a BlockingRead, session: &str) -> &'a ChainAnswer {
    read.answers.iter().find(|answer| answer.key.session.id == session).unwrap()
}

#[test]
fn a_lock_names_a_table_or_the_rows_of_one_and_nothing_that_an_application_wrote() {
    let object = |database, id| Some(Numbers { database, entity: Entity::Object(id) });
    let rows = |database, id| Some(Numbers { database, entity: Entity::Rows(id) });
    for (resource, numbers) in [
        ("OBJECT: 5:245575913:0", object(5, 245_575_913)),
        ("OBJECT: 5:245575913:0 [COMPILE]", object(5, 245_575_913)),
        ("OBJECT: 5:-12:0", object(5, -12)),
        ("KEY: 5:72057594043432960 (8194443284a0)", rows(5, 72_057_594_043_432_960)),
        ("HOBT: 5:72057594043432960 [COMPILE]", rows(5, 72_057_594_043_432_960)),
        ("XACT: 5:1251:0 KEY: 5:72057594043432960 (8194443284a0)", rows(5, 72_057_594_043_432_960)),
        ("XACT: 5:1251:0", None),
        ("PAGE: 5:1:128", None),
        ("RID: 5:1:128:0", None),
        ("DATABASE: 5:0", None),
        ("APPLICATION: 5:0", None),
        ("KEY: 5", None),
        ("5:1:128", None),
    ] {
        assert_eq!(Numbers::of(resource), numbers, "{resource}");
    }
}

#[test]
fn a_name_that_is_missing_can_be_looked_up_in_the_database_of_the_lock() {
    let command = |resource: &str| Numbers::of(resource).unwrap().lookup().command;
    assert_eq!(command("OBJECT: 5:245575913:0"), "SELECT OBJECT_NAME(245575913, 5)");
    assert_eq!(
        command("KEY: 5:72057594043432960 (8194443284a0)"),
        "SELECT OBJECT_NAME(object_id) FROM sys.partitions WHERE hobt_id=72057594043432960 AND DB_ID()=5"
    );
}

/// Twenty sessions call a procedure while somebody has its ALTER open. Only the first of them names that session.
#[tokio::test]
async fn everybody_who_waits_for_a_procedure_that_is_being_changed_gets_its_name_from_one_query() {
    let mut sessions = vec![waiting(42, 55, "LCK_M_SCH_S", PROCEDURE)];
    sessions.extend((60..63).map(|session| waiting(session, 42, "LCK_M_SCH_S", PROCEDURE)));
    sessions.push(owner());
    let (read, queries) = follow_up(sessions, "Sch-M", vec![Ok(vec![name(0, "dbo.place_order", None, "P")])]).await;
    let read = read.unwrap();
    assert_eq!(queries, 11, "one for the lock and one for the name");
    for session in ["42", "60", "61", "62"] {
        let object = about(&read, session).waited_for.as_ref().unwrap();
        assert_eq!((object.name.as_str(), object.kind), ("dbo.place_order", Some(DerivedObjectKind::Procedure)));
        assert_eq!(object.seen_at, "2026-11-13T11:00:02.123456700Z");
        assert_eq!(object.resource.native.id, PROCEDURE.trim());
    }
    let held = about(&read, "55").held.as_ref().unwrap();
    let mode = held.mode.as_ref().unwrap();
    assert_eq!((mode.native.as_str(), mode.changes_object), ("Sch-M", true));
    assert_eq!(held.resource.native.id, PROCEDURE.trim());
}

#[tokio::test]
async fn a_lock_on_rows_names_the_table_and_the_index_and_changes_neither() {
    let sessions = vec![waiting(42, 55, "LCK_M_X", "KEY: 5:72057594047234048 (8194443284a0)"), owner()];
    let named = name(0, "dbo.orders", Some("by_customer"), "U");
    let (read, _) = follow_up(sessions, "X", vec![Ok(vec![named])]).await;
    let read = read.unwrap();
    let object = about(&read, "42").waited_for.as_ref().unwrap();
    assert_eq!((object.name.as_str(), object.index.as_deref()), ("dbo.orders", Some("by_customer")));
    assert_eq!(object.kind, Some(DerivedObjectKind::Table));
    assert!(about(&read, "42").object_lookup.is_none(), "nobody has to look it up");
    let mode = about(&read, "55").held.as_ref().unwrap().mode.as_ref().unwrap();
    assert_eq!((mode.native.as_str(), mode.changes_object), ("X", false));
}

#[tokio::test]
async fn a_name_that_is_missing_costs_nothing_else() {
    let sessions = vec![waiting(42, 55, "LCK_M_SCH_S", PROCEDURE), owner()];
    let refused = Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.unsupported"));
    for names in [
        Ok(vec![]),
        Ok(vec![name(7, "dbo.another", None, "P")]),
        Err(ReadError::Source(refused)),
        Err(ReadError::Stopped(CollectionStop::TimedOut)),
    ] {
        let (read, queries) = follow_up(sessions.clone(), "Sch-M", vec![names]).await;
        let read = read.unwrap();
        assert_eq!(queries, 11);
        assert!(read.answers.iter().all(|answer| answer.waited_for.is_none()));
        let lookup = about(&read, "42").object_lookup.as_ref().unwrap();
        assert_eq!(lookup.command, "SELECT OBJECT_NAME(245575913, 5)");
        assert_eq!((lookup.permission.as_str(), &about(&read, "55").object_lookup), ("VIEW DEFINITION", &None));
        assert!(about(&read, "55").held.is_some());
    }
}

#[tokio::test]
async fn nobody_asks_for_names_without_a_lock_that_has_one() {
    let mut reader = reader(vec![], CollectionBudget::default());
    let page = asked(vec![waiting(42, 55, "PAGELATCH_EX", "5:1:128"), owner()]).await;
    let procedure = asked(vec![waiting(42, 55, "LCK_M_SCH_S", PROCEDURE), owner()]).await;
    let wanted = |asked: &[ChainMember]| asked.iter().filter_map(WantedName::of).collect::<Vec<_>>();
    let (none, one) = (wanted(&page), wanted(&procedure));
    assert_eq!((none.len(), one.len()), (0, 1));
    let mut answers = Vec::new();
    reader.name_locked_objects(&none, None, &mut answers).await.unwrap();
    assert!(answers.is_empty());
    let gone = Some(MissingReason::NotInTime);
    assert_eq!(reader.name_locked_objects(&one, gone, &mut answers).await.unwrap(), gone);
    assert!(answers.iter().all(|answer| answer.waited_for.is_none() && answer.object_lookup.is_some()));
    assert_eq!((reader.close().await, reader.query_count()), (SourceShutdown::Quiescent, 0));
}

/// The longest way through each kind of follow-up fits into its limit exactly, also if the request is gone. The tests
/// against a real server compare with the same limits.
#[tokio::test]
async fn a_follow_up_that_needs_every_question_sends_exactly_as_many_queries_as_are_declared() {
    let rows = vec![waiting(42, 55, "LCK_M_X", "KEY: 5:72057594047234048 (8194443284a0)"), owner()];
    let mut schema = schema_locks::actors();
    schema[1] = replace(&schema[1], &[("wait_resource", Val::Text(PROCEDURE.into()))]);
    let locks = || schema_locks::endpoint(schema_locks::entries());
    let mut schema_replies = schema_locks::replies(locks(), locks());
    drop(schema_replies.remove(schema_locks::TEXTS));
    for (sessions, mut values, most, binding) in [
        (rows.clone(), replies(vec![], false, false), MAX_ENDED_WAIT_QUERIES, ParticipantMissing),
        (rows.clone(), replies(rows, true, false), MAX_ROW_LOCK_QUERIES, Matched),
        (schema, schema_replies, MAX_BLOCKING_READER_QUERIES, Matched),
    ] {
        let asked = asked(sessions.clone()).await;
        let lookup = BlockingLookup {
            recorded: asked.iter().filter_map(RecordedWork::of).collect(),
            ends: ChainEnd::all_in(&asked),
            locks: asked.iter().filter_map(WantedName::of).collect(),
            ..lookup_of(sessions[0].clone()).await
        };
        // Somebody begins to change a procedure while the texts are read, so they are read again. That takes too long, and
        // the driver asks whether a transaction is open before it goes on.
        let at = values.len().min(schema_locks::TEXTS);
        values.splice(
            at..at,
            [Err(refusal(ErrorCode::Timeout, 1222)), Err(ReadError::Stopped(CollectionStop::TimedOut))],
        );
        values.push(Ok(vec![row(0, &recorded("8v"))]));
        values.push(Ok(vec![name(0, "dbo.close_day", None, "P ")]));
        let mut current = reader(values, CollectionBudget::default())
            .map_fixture_session(|session| session.with_binding(Pinned).with_query_limit(most));
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!((read.outcome.binding, current.query_count()), (binding, most));
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[test]
fn the_read_stays_in_its_database_and_waits_for_nobody() {
    let sql = query();
    assert!(sql.contains("/* culprit */") && sql.contains("WHERE l.database_id=DB_ID()"));
    let names = sql.find("INSERT @name").unwrap();
    assert!(sql.find("SET LOCK_TIMEOUT 0").unwrap() < names, "it asks without waiting");
    assert!(sql[names..].contains("ERROR_NUMBER()<>1222"));
    assert!(!sql.contains("OBJECT_NAME(") && !sql.contains("dm_tran_locks"));
}
