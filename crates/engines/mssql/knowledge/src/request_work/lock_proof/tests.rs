use super::recorded::{RECORDED, RECORDED_FOR_A_GUEST, heads_asked_about, recorded, row};
use super::*;
use crate::request_work::mssql_request_statement_identity;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::{ErrorCode, NativeActivityIdentity};
use culprit_protocol::CollectionStop;
use serde_json::{Value, json};

const LOGIN: &str = "2026-12-25T14:05:09.9100000";

/// Whatever sorts or hashes waits for query memory in a memory incident. That was measured, and no test without a server
/// can see the plan. These are the parts of the text that brought a sort back.
#[test]
fn nothing_in_the_statement_asks_for_query_memory() {
    let sql = sql::query();
    for sorts in [".nodes(", "ORDER BY", "GROUP BY", "DISTINCT", " UNION SELECT"] {
        assert!(!sql.contains(sorts), "{sorts}");
    }
    assert!(sql.contains("FROM sys.dm_tran_locks l JOIN @head h ON h.session_id+0=l.request_session_id"));
    let with_heads =
        sql.split(';').filter(|statement| statement.contains("FROM @head h") || statement.contains("JOIN @head h"));
    for statement in with_heads.filter(|statement| statement.contains(" JOIN ")) {
        let hints = statement.rsplit_once("OPTION(").unwrap_or_else(|| panic!("{statement}")).1;
        assert!(hints.contains("LOOP JOIN") && hints.contains("MAXDOP 1"), "{statement}");
    }
    for function in ["sys.dm_exec_sql_text(", "sys.dm_exec_input_buffer("] {
        for before in sql.split(function).collect::<Vec<_>>().split_last().unwrap().1 {
            assert!(
                before.ends_with(" FROM ") && before.rsplit_once("APPLY ").unwrap().1.starts_with("(SELECT TOP(1) ")
            );
        }
    }
}

/// SQL Server keeps one plan for one text and one list of types. Other types for each number of heads would mean another
/// plan each time.
#[tokio::test]
async fn one_head_and_twelve_are_asked_about_with_the_same_types() {
    let line = recorded("1c");
    let kinds = async |sessions: i16| {
        let heads = (57..57 + sessions).map(|session| head_of(session, &line).unwrap()).collect::<Vec<_>>();
        let mut reader = FakeRead::new(vec![Ok(vec![])]);
        lock_takers(&mut reader, &heads).await.unwrap();
        assert_eq!(heads_asked_about(&reader.calls[0].parameters).len(), heads.len());
        let is_number = |value: &SqlParameter| matches!(value, SqlParameter::Integer(_) | SqlParameter::NullInteger);
        reader.calls[0].parameters.iter().map(is_number).collect::<Vec<_>>()
    };
    let (one, twelve) = (kinds(1).await, kinds(12).await);
    assert_eq!(one, twelve);
    let last = one.len();
    let sql = sql::query();
    assert!(sql.contains(&format!("@P{last})")) && !sql.contains(&format!("@P{}", last + 1)), "{last}");
}

const FROM_LOCKS: LockTaker = LockTaker::CurrentStatement(ShownBy::Locks);
const FROM_TRANSACTION: LockTaker = LockTaker::CurrentStatement(ShownBy::Transaction);

/// Here the current statement took the lock.
const TOOK_IT: &[&str] = &[
    "1a", "1b", "1c", "1d", "1e", "1f", "1g", "1i", "1k", "3c", "4a", "4b", "4c", "4d", "4e", "4f", "4g", "4h", "4i",
    "4j", "4o", "7c", "7d", "7e", "7g", "7h",
];

/// Here the session is idle, and its last request began the transaction and took the lock.
const LAST_REQUEST: &[&str] = &["8v", "8w"];

/// Here it may not say so. In most of them another statement took the lock, and in the others nothing shows that the
/// current one did.
fn must_not_confirm(case: &str) -> Option<UnknownTaker> {
    Some(match case {
        "1h" | "1j" | "1l" | "1m" | "1n" | "1o" | "1p" | "1q" | "1r" | "3a" | "4k" | "4l" | "4m" | "4n" | "7a"
        | "7b" | "7f" => UnknownTaker::InsideAnotherStatement,
        "1v" | "1w" | "1x" | "1y" | "1z" | "2a" | "2j" | "2k" | "2l" | "2s" | "2u" | "3b" | "5d" | "8b" | "8c"
        | "8d" | "8e" | "8f" | "8g" | "8h" | "8i" | "8o" | "8p" | "8q" | "8r" | "8s" | "8u" | "8x" => {
            UnknownTaker::OpenTransaction
        }
        "1t" | "2p" | "6a" | "6b" | "6c" | "8y" | "8z" => UnknownTaker::HeldByCursor,
        "1u" | "6d" => UnknownTaker::HeldBySession,
        // SQL Server names the session between the two as the blocker of the one that waits.
        "6e" | "6g" | "6h" => UnknownTaker::NoConflictingLock,
        "7i" => UnknownTaker::NotTried(NotTried::ServiceBroker),
        _ => return None,
    })
}
/// The same without the list of locks. What only the list can show has another reason then.
fn must_not_confirm_without_the_list(case: &str) -> Option<UnknownTaker> {
    must_not_confirm(case).map(|reason| match reason {
        // Here the transaction already leaves it open.
        UnknownTaker::HeldByCursor if matches!(case, "2p" | "8y") => UnknownTaker::OpenTransaction,
        UnknownTaker::HeldByCursor => UnknownTaker::OpenCursor,
        UnknownTaker::NoConflictingLock => UnknownTaker::WaitEnded,
        reason => reason,
    })
}

fn head(line: &Value) -> std::result::Result<LockHead, UnknownTaker> {
    head_of(57, line)
}
fn head_of(session: i16, line: &Value) -> std::result::Result<LockHead, UnknownTaker> {
    let number = |name: &str| line[name].as_i64().unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let (wait_type, resource) = (text(&line["wait"][0]), text(&line["wait"][1]));
    let transaction = number("transaction").to_string();
    if let Some(last_started) = line["last_started"].as_str() {
        return LockHead::idle(&key(session, false), last_started, &transaction, &wait_type, &resource);
    }
    let (begin, end) = (u32::try_from(number("begin")).unwrap(), i32::try_from(number("end")).unwrap());
    let statement = mssql_request_statement_identity(&text(&line["handle"]), begin, end, 5);
    LockHead::new(&key(session, true), statement.as_ref(), &transaction, &wait_type, &resource)
}
fn key(session: i16, request: bool) -> ActivityKey {
    let identity = |id: String| NativeActivityIdentity { id, generation: LOGIN.into() };
    ActivityKey {
        session: identity(session.to_string()),
        request: request.then(|| identity("0".into())),
        transaction: None,
    }
}
async fn answer(line: &Value) -> LockTaker {
    let head = match head(line) {
        Ok(head) => head,
        Err(reason) => return LockTaker::Unknown(reason),
    };
    let mut reader = FakeRead::new(vec![Ok(vec![row(0, line)])]);
    lock_takers(&mut reader, &[head]).await.unwrap().takers.remove(0)
}
/// The same look on a server that has too many locks to list.
fn without_the_list(mut line: Value) -> Value {
    line["look"]["list"] = json!("too-long");
    line["look"]["cursors"] = line["cursors"].clone();
    line["locks"] = json!([]);
    line
}
/// The recorded case, which proves something, with one column changed.
fn with(case: &str, column: &str, value: Value) -> Value {
    let mut line = recorded(case);
    line["look"][column] = value;
    line
}

#[tokio::test]
async fn each_planted_case_gets_the_answer_that_its_script_knows() {
    let mut seen = BTreeSet::new();
    for line in RECORDED.lines().map(|line| serde_json::from_str::<Value>(line).unwrap()) {
        let case = line["case"].as_str().unwrap().to_owned();
        let (with_list, without_list) = match must_not_confirm(&case).zip(must_not_confirm_without_the_list(&case)) {
            Some((reason, other)) => (LockTaker::Unknown(reason), LockTaker::Unknown(other)),
            None if TOOK_IT.contains(&case.as_str()) => (FROM_LOCKS, FROM_TRANSACTION),
            None if LAST_REQUEST.contains(&case.as_str()) => {
                (LockTaker::LastRequest(ShownBy::Locks), LockTaker::LastRequest(ShownBy::Transaction))
            }
            None => panic!("nobody has said what {case} proves"),
        };
        let what = format!("{case}, {}, on {}", line["what"], line["server"]);
        assert_eq!(answer(&line).await, with_list, "{what}");
        assert_eq!(answer(&without_the_list(line)).await, without_list, "{what}, without the list");
        seen.insert(case);
    }
    assert!(TOOK_IT.iter().chain(LAST_REQUEST).all(|case| seen.contains(*case)), "{seen:?}");
}

/// The same look on Azure SQL Database by a login that doesn't own the database. An error of
/// sys.dm_exec_input_buffer leaves the same row on another server.
fn start_not_shown(mut line: Value, started: &str, has_service_broker: bool) -> Value {
    line["started"] = json!(started);
    line["has_service_broker"] = json!(has_service_broker);
    line["look"]["event_type"] = Value::Null;
    line["look"]["sent_as_such"] = Value::Null;
    line
}

/// A login that sees neither the start of a request nor the definitions still gets every answer that is certain, and never
/// a wrong one.
#[tokio::test]
async fn a_guest_gets_no_statement_that_ran_inside_another_one() {
    use UnknownTaker::{InsideAnotherStatement, OpenTransaction, StartNotShown, Unclear};
    let mut seen = BTreeSet::new();
    for line in RECORDED_FOR_A_GUEST.lines().map(|line| serde_json::from_str::<Value>(line).unwrap()) {
        let case = line["case"].as_str().unwrap().to_owned();
        let expected = match case.as_str() {
            // One batch, one procedure and the parameterized statements, whoever sent them.
            "1a" | "1b" | "1b forced" | "1c" | "1d" | "1i" | "4h" | "4i" | "4j" | "7c" | "kb" => FROM_LOCKS,
            reason => LockTaker::Unknown(match reason {
                // A trigger runs EXEC('UPDATE ...'). SQL Server parameterizes the text, and it looks like the client's.
                "1n" | "1n forced" | "k5" | "k8" | "kk forced" => StartNotShown,
                // The same without a trigger. The client's own text has no parameters, or a procedure calls it.
                "1f" | "1g" | "1h" | "1j" | "kc" | "kc forced" => StartNotShown,
                // A trigger runs a procedure, sp_executesql, sp_prepexec or sp_execute.
                "k7" => StartNotShown,
                "k1" | "k2" | "k2 forced" | "k3" | "k4" => InsideAnotherStatement,
                "1q" | "1r" | "3a" | "7f" | "kd" => InsideAnotherStatement,
                "8q" | "8r" => OpenTransaction,
                // Nothing says that this is a procedure. The first is a trigger, and the other had never ended before.
                "1l" | "1m" => Unclear,
                _ => panic!("nobody has said what {case} proves"),
            }),
        };
        assert_eq!(answer(&line).await, expected, "{case}, {}", line["what"]);
        seen.insert(case);
    }
    assert!(["1n", "1n forced", "k1", "k5", "k8", "kk forced", "kb", "kc"].iter().all(|case| seen.contains(*case)));
}

/// The trigger's EXEC('UPDATE ...') has the same command, the same kind of plan and the same level as a statement that the
/// client parameterized. SQL Server's own names for the parameters are the only difference.
#[tokio::test]
async fn a_string_that_a_trigger_runs_is_never_confirmed() {
    let cases = ["1n", "1n forced", "k5", "k8", "kk forced"];
    let lines = RECORDED_FOR_A_GUEST.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
    let lines = lines.filter(|line| cases.contains(&line["case"].as_str().unwrap())).collect::<Vec<_>>();
    assert_eq!(lines.len(), cases.len());
    for line in lines {
        assert_eq!((&line["look"]["nest_level"], &line["look"]["command"]), (&json!(2), &json!("UPDATE")));
        let hidden = LockTaker::Unknown(UnknownTaker::StartNotShown);
        assert_eq!(answer(&line).await, hidden, "{}", line["case"]);
        assert_eq!(answer(&without_the_list(line.clone())).await, hidden, "{}, without the list", line["case"]);
        // What tells the two apart.
        let mut of_the_client = line;
        of_the_client["look"]["named_parameters"] = json!(true);
        assert_eq!(answer(&of_the_client).await, FROM_LOCKS);
    }
}

/// Whoever took the lock in one of these cases, the answer never names another statement than with the whole look.
#[tokio::test]
async fn without_the_start_of_a_request_only_a_direct_call_is_proven() {
    let mut proven = BTreeSet::new();
    let mut open = BTreeSet::new();
    for line in RECORDED.lines().map(|line| serde_json::from_str::<Value>(line).unwrap()) {
        let case = line["case"].as_str().unwrap().to_owned();
        // Azure SQL Database has no Service Broker, so nothing like this happens there.
        if case == "7i" {
            continue;
        }
        let whole = answer(&line).await;
        let level = line["look"]["nest_level"].as_i64();
        let running = line["last_started"].is_null();
        for started in ["not-asked", "refused"] {
            let found = answer(&start_not_shown(line.clone(), started, false)).await;
            let what = format!("{case}, {}, {started}", line["what"]);
            if found == LockTaker::Unknown(UnknownTaker::StartNotShown) {
                assert_eq!((level, running), (Some(2), true), "{what}");
                open.insert(case.clone());
            } else {
                assert_eq!(found, whole, "{what}");
                proven.extend((found == FROM_LOCKS).then(|| case.clone()));
            }
            // Elsewhere Service Broker can have started it, and then nothing about a running request is proven.
            let elsewhere = answer(&start_not_shown(line.clone(), started, true)).await;
            let hidden = LockTaker::Unknown(UnknownTaker::RightMissing);
            assert!(elsewhere == hidden || elsewhere == found && !matches!(found, FROM_LOCKS), "{what}: {elsewhere:?}");
        }
    }
    // A batch, a procedure that the client calls, and in contrast both ways to reach the second level.
    assert!(["1a", "1c"].iter().all(|case| proven.contains(*case)), "{proven:?}");
    assert!(["1b", "1f", "1n"].iter().all(|case| open.contains(*case)), "{open:?}");
}

/// A CLR procedure reaches the first level too.
#[tokio::test]
async fn clr_code_stays_in_question_without_the_start_of_a_request() {
    for (case, expected) in [("1i", UnknownTaker::NotTried(NotTried::ClrCode)), ("1b", UnknownTaker::StartNotShown)] {
        let line = start_not_shown(with(case, "clr_enabled", json!(1)), "not-asked", false);
        assert_eq!(answer(&line).await, LockTaker::Unknown(expected), "{case}");
    }
}

/// Each statement about how a request was started has a TRY of its own after everything else that the proof needs. What the
/// server does with each error is tried on a real one.
#[test]
fn an_error_about_the_start_of_a_request_costs_nothing_else() {
    let sql = sql::query();
    let parts = sql.split("BEGIN TRY").collect::<Vec<_>>();
    let [_, _, facts, parameters, kind, start] = parts.as_slice() else { panic!("{} parts", parts.len()) };
    assert!(facts.contains("INSERT @fact") && parameters.contains("dm_exec_sql_text"));
    assert!(kind.contains("dm_exec_procedure_stats") && !kind.contains("dm_exec_input_buffer"));
    let (tried, caught) = start.split_once("END TRY").unwrap();
    assert!(tried.contains("dm_exec_input_buffer") && tried.trim_end().ends_with("SET @started='shown';"));
    let caught = caught.split_once("END CATCH").unwrap().0;
    let errors = caught.split_once("NOT IN(").unwrap().1.split_once(')').unwrap().0;
    let errors = errors.split(',').collect::<Vec<_>>();
    assert!(["262", "297", "300", "916"].iter().all(|error| errors.contains(error)), "{errors:?}");
    assert!(!errors.contains(&"1222"), "a lock timeout ends the whole look");
}

#[tokio::test]
async fn the_last_request_of_an_idle_session_needs_every_condition_too() {
    use NotTried as Never;
    use UnknownTaker as Why;
    let recorded_line = recorded("8w");
    assert_eq!(answer(&recorded_line).await, LockTaker::LastRequest(ShownBy::Locks));
    for (column, value, reason) in [
        ("still_idle", json!(false), Why::MovedOn),
        // Equal times are no proof, because SQL Server rounds both.
        ("began_in_last_request", json!(false), Why::OpenTransaction),
        ("began_in_last_request", Value::Null, Why::Unclear),
        ("opened_by_user", Value::Null, Why::Unclear),
        ("connections", json!(2), Why::NotTried(Never::SeveralRequests)),
        ("connections", Value::Null, Why::Unclear),
        ("enlisted", json!(true), Why::NotTried(Never::DistributedTransaction)),
        ("bound", json!(true), Why::NotTried(Never::DistributedTransaction)),
    ] {
        let line = with("8w", column, value);
        assert_eq!(answer(&line).await, LockTaker::Unknown(reason.clone()), "{column}");
        assert_eq!(answer(&without_the_list(line)).await, LockTaker::Unknown(reason), "{column}, without the list");
    }
    let mut hidden = without_the_list(recorded_line);
    hidden["look"]["all_visible"] = json!(false);
    assert_eq!(answer(&hidden).await, LockTaker::Unknown(UnknownTaker::RightMissing));
}

/// sys.dm_exec_cursors returns no rows to a login without the right, and no error.
#[tokio::test]
async fn without_the_list_a_hidden_cursor_leaves_a_doubt() {
    let line = without_the_list(recorded("1c"));
    assert_eq!(answer(&line).await, FROM_TRANSACTION);
    let changed = |column: &str, value: Value| {
        let mut line = line.clone();
        line["look"][column] = value;
        line
    };
    assert_eq!(answer(&changed("all_visible", json!(false))).await, LockTaker::ProbablyCurrentStatement);
    assert_eq!(answer(&changed("cursors", Value::Null)).await, LockTaker::ProbablyCurrentStatement);
    let mut hidden = changed("all_visible", json!(false));
    hidden["look"]["cursors"] = json!(1);
    assert_eq!(answer(&hidden).await, LockTaker::Unknown(UnknownTaker::OpenCursor), "a cursor that is seen counts");
    let ended = changed("named_as_blocker", json!(false));
    assert_eq!(answer(&ended).await, LockTaker::Unknown(UnknownTaker::WaitEnded));
}

#[tokio::test]
async fn the_answer_says_what_became_of_the_list() {
    for (list, held, expected) in [
        ("read", json!(43), LockList::Read),
        ("refused", Value::Null, LockList::Refused),
        ("too-long", json!(250_001), LockList::TooLong { held: 250_001 }),
        ("unknown", Value::Null, LockList::Unknown),
    ] {
        let mut line = with("1c", "list", json!(list));
        line["look"]["locks_held"] = held;
        let mut reader = FakeRead::new(vec![Ok(vec![row(0, &line)])]);
        assert_eq!(lock_takers(&mut reader, &[head(&line).unwrap()]).await.unwrap().list, expected);
    }
}

#[tokio::test]
async fn one_condition_less_is_no_proof() {
    use NotTried as Never;
    use UnknownTaker as Why;
    // 1c is a procedure that the client calls, 1b is sp_executesql, and 4f a SELECT that has changed nothing.
    for (case, column, value, reason) in [
        ("1c", "still_runs", json!(false), Why::MovedOn),
        ("1c", "command", Value::Null, Why::MovedOn),
        ("1c", "requests", json!(2), Why::NotTried(Never::SeveralRequests)),
        ("1c", "requests", Value::Null, Why::Unclear),
        ("1c", "enlisted", json!(true), Why::NotTried(Never::DistributedTransaction)),
        ("1c", "bound", json!(true), Why::NotTried(Never::DistributedTransaction)),
        ("1c", "opened_by_user", json!(true), Why::OpenTransaction),
        ("1c", "opened_by_user", Value::Null, Why::Unclear),
        ("1c", "transaction_name", json!("INSERT EXEC"), Why::InsideAnotherStatement),
        ("1c", "transaction_name", Value::Null, Why::Unclear),
        ("1c", "event_type", json!("No Event"), Why::NotTried(Never::ServiceBroker)),
        ("1c", "event_type", Value::Null, Why::NotTried(Never::ServiceBroker)),
        ("1c", "native", json!(true), Why::NotTried(Never::CompiledToNativeCode)),
        ("1c", "native", Value::Null, Why::Unclear),
        ("1c", "module_type", json!("TR"), Why::InsideAnotherStatement),
        ("1c", "module_type", Value::Null, Why::Unclear),
        ("1c", "nest_level", json!(3), Why::InsideAnotherStatement),
        ("1c", "nest_level", Value::Null, Why::Unclear),
        ("1b", "sent_as_such", json!(false), Why::InsideAnotherStatement),
        ("1b", "nest_level", json!(3), Why::InsideAnotherStatement),
        ("4f", "transaction_type", Value::Null, Why::Unclear),
    ] {
        let changed = format!("{case} with {column} = {value}");
        assert_eq!(answer(&recorded(case)).await, FROM_LOCKS, "{case} as recorded");
        let line = with(case, column, value);
        assert_eq!(answer(&line).await, LockTaker::Unknown(reason.clone()), "{changed}");
        assert_eq!(answer(&without_the_list(line)).await, LockTaker::Unknown(reason), "{changed}, without the list");
    }
}

/// A CLR procedure can send a text too, and adds a level like EXEC does.
#[tokio::test]
async fn clr_code_is_in_question_only_where_nothing_shows_who_sent_the_text() {
    for (case, expected) in [
        ("1i", LockTaker::Unknown(UnknownTaker::NotTried(NotTried::ClrCode))),
        ("1a", FROM_LOCKS),
        ("1b", FROM_LOCKS),
        ("1c", FROM_LOCKS),
    ] {
        assert_eq!(answer(&with(case, "clr_enabled", json!(1))).await, expected, "{case}");
    }
}

/// SQL Server leaves out the rows that a login may not see, without an error.
#[tokio::test]
async fn a_missing_row_is_a_missing_right_unless_the_login_sees_every_row() {
    for column in ["requests", "opened_by_user", "transaction_name", "event_type"] {
        let mut line = recorded("1c");
        line["look"]["all_visible"] = json!(false);
        assert_eq!(answer(&line).await, FROM_LOCKS, "what is there still counts");
        line["look"][column] = Value::Null;
        assert_eq!(answer(&line).await, LockTaker::Unknown(UnknownTaker::RightMissing), "{column}");
    }
    let mut line = recorded("1c");
    line["locks"] = json!([]);
    assert_eq!(answer(&line).await, LockTaker::Unknown(UnknownTaker::NoConflictingLock));
    line["look"]["all_visible"] = json!(false);
    assert_eq!(answer(&line).await, LockTaker::Unknown(UnknownTaker::RightMissing));
}

#[tokio::test]
async fn every_lock_of_the_session_on_the_resource_must_belong_to_the_transaction() {
    let own = recorded("1c")["locks"][0].clone();
    let transaction = own["owner_id"].as_str().unwrap();
    let lock =
        |owner: &str, id: &str, status: &str| json!({"mode": "S", "status": status, "owner": owner, "owner_id": id});
    for (other, reason) in [
        (lock("CURSOR", "0", "GRANT"), UnknownTaker::HeldByCursor),
        (lock("SESSION", "0", "GRANT"), UnknownTaker::HeldBySession),
        (lock("SHARED_TRANSACTION_WORKSPACE", "0", "GRANT"), UnknownTaker::Unclear),
        (lock("TRANSACTION", "4711", "GRANT"), UnknownTaker::OpenTransaction),
        (lock("TRANSACTION", transaction, "CONVERT"), UnknownTaker::Unclear),
    ] {
        for locks in [json!([own, other]), json!([other, own])] {
            let mut line = recorded("1c");
            line["locks"] = locks;
            assert_eq!(answer(&line).await, LockTaker::Unknown(reason.clone()), "{}", line["locks"]);
        }
    }
    let mut line = recorded("1c");
    line["locks"] = json!([own, lock("TRANSACTION", transaction, "GRANT")]);
    assert_eq!(answer(&line).await, FROM_LOCKS, "both are the transaction's");
}

/// A bulk load locks its whole table with BU. `tried/2022.txt` and `tried/2025.txt` have an X that waits for one.
#[tokio::test]
async fn a_lock_counts_if_its_mode_is_known_to_be_in_the_way() {
    let mut line = recorded("1c");
    line["wait"][1] = json!("OBJECT: 5:1205579333:0");
    for (mode, expected) in [
        ("BU", FROM_LOCKS),
        ("Sch-S", LockTaker::Unknown(UnknownTaker::NoConflictingLock)),
        ("NEW", LockTaker::Unknown(UnknownTaker::NotTried(NotTried::LockMode))),
    ] {
        line["locks"][0]["mode"] = json!(mode);
        assert_eq!(answer(&line).await, expected, "{mode}");
    }
}

#[test]
fn a_lock_is_named_as_the_server_lists_it() {
    let read = |resource: &str| {
        let lock = WantedLock::read("LCK_M_X", resource)?;
        assert_eq!((lock.wait_type.as_str(), lock.resource.as_str()), ("LCK_M_X", resource.trim()));
        assert_eq!(lock.database, 5);
        Ok((lock.kind, lock.entity, lock.partition, lock.description))
    };
    let rows = Some(72_057_594_047_234_048);
    for (resource, kind, entity, partition, description) in [
        // SQL Server pads the text of some resources with spaces.
        ("KEY: 5:72057594047234048 (8194443284a0)     ", "KEY", rows, None, "(8194443284a0)"),
        ("RID: 5:1:736:12", "RID", None, None, "1:736:12"),
        ("PAGE: 5:1:512", "PAGE", None, None, "1:512"),
        ("OBJECT: 5:1205579333:3", "OBJECT", Some(1_205_579_333), Some(3), ""),
        ("XACT: 5:1251:0 KEY: 5:72057594047234048 (8194443284a0)", "XACT", None, None, "XACT: 5:1251:0"),
        ("XACT: 5:1254:0 RID: 5:1:736:0", "XACT", None, None, "XACT: 5:1254:0"),
    ] {
        assert_eq!(read(resource), Ok((kind, entity, partition, description.into())), "{resource}");
    }
    let not_tried = |what| UnknownTaker::NotTried(what);
    for resource in [
        "METADATA: database_id = 5 SECURITY_CACHE",
        "HOBT: 5:72057594047234048",
        "DATABASE: 5:0",
        "KEY: 5:7 (81\"/>)",
        "XACT: 5:1251:0 KEY: 5:7 (81\"/>)",
        "KEY: 5:7 ()",
        "KEY: 5:7",
        "RID: 5:1:-7:0",
        "RID: 5:1:7",
        "OBJECT: 5:x:0",
    ] {
        assert_eq!(read(resource), Err(not_tried(NotTried::LockedResource)), "{resource}");
    }
    assert_eq!(read("APPLICATION: 5:0:[job]:(0d4bd1c1)"), Err(UnknownTaker::HeldBySession));
    assert_eq!(read(""), Err(UnknownTaker::Unclear));
    for wait in ["LCK_M_NEW", "PAGELATCH_EX"] {
        assert_eq!(WantedLock::read(wait, "PAGE: 5:1:512"), Err(not_tried(NotTried::LockMode)), "{wait}");
    }
}

#[tokio::test]
async fn one_query_asks_about_all_heads_and_about_each_session_once() {
    let line = recorded("1c");
    let mut heads = (57..70).map(|session| head_of(session, &line).unwrap()).collect::<Vec<_>>();
    heads.insert(1, head_of(57, &recorded("1a")).unwrap());
    let rows = (2..13).map(|ordinal| row(ordinal, &line)).collect();
    let mut reader = FakeRead::new(vec![Ok(rows)]);
    let answers = lock_takers(&mut reader, &heads).await.unwrap().takers;
    assert_eq!(
        answers[0],
        LockTaker::Unknown(UnknownTaker::ReadFailed(CollectionStop::InvalidPage)),
        "its row is missing"
    );
    assert_eq!(answers[1], LockTaker::Unknown(UnknownTaker::NotAsked), "a second head of the first session");
    assert!(answers[2..13].iter().all(|answer| *answer == FROM_LOCKS), "{answers:?}");
    assert_eq!(answers[13], LockTaker::Unknown(UnknownTaker::NotAsked), "one more than a read asks about");
    let [call] = &reader.calls[..] else { panic!("one query") };
    assert_eq!(call.parameters[0], SqlParameter::Integer(250_000));
    let asked = heads_asked_about(&call.parameters);
    let sessions = asked.iter().map(|head| head["session_id"].clone()).collect::<Vec<_>>();
    assert_eq!(sessions, (57..69).map(SqlParameter::Integer).collect::<Vec<_>>());
    let text = |value: &str| SqlParameter::Text(value.into());
    for head in &asked {
        assert_eq!(*head["wait_type"], text("LCK_M_X"));
        assert_eq!(*head["waits_for"], text("KEY: 5:72057594047234048 (8194443284a0)"));
        assert_eq!((head["kind"], head["description"]), (&text("KEY"), &text("(8194443284a0)")));
        assert_eq!((head["last_started"], head["partition_id"]), (&SqlParameter::NullText, &SqlParameter::NullInteger));
        assert_eq!(*head["login_time"], text(LOGIN));
    }

    let mut idle = FakeRead::new(vec![]);
    assert!(lock_takers(&mut idle, &[]).await.unwrap().takers.is_empty());
    assert!(idle.calls.is_empty(), "without a head nothing is asked");
}

#[tokio::test]
async fn a_read_that_fails_says_why_and_ends_the_question_only_if_nobody_knows_what_still_runs() {
    let heads = [head(&recorded("1c")).unwrap()];
    for (error, reason) in [
        (refusal(ErrorCode::PermissionDenied, 300), UnknownTaker::RightMissing),
        (refusal(ErrorCode::Timeout, 1222), UnknownTaker::ReadFailed(CollectionStop::TimedOut)),
    ] {
        let mut reader = FakeRead::new(vec![Err(error)]);
        assert_eq!(lock_takers(&mut reader, &heads).await.unwrap().takers, [LockTaker::Unknown(reason)]);
    }
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    let late = lock_takers(&mut reader, &heads).await.unwrap();
    assert_eq!(late.failed, Some(MissingReason::NotInTime));
    assert_eq!(late.takers, [LockTaker::Unknown(UnknownTaker::ReadFailed(CollectionStop::TimedOut))]);
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))]);
    assert!(lock_takers(&mut reader, &heads).await.is_err());
}

#[test]
fn a_head_without_a_statement_is_not_asked_about() {
    let Seen::Running { statement: known, .. } = head(&recorded("1c")).unwrap().seen else { panic!("1c runs") };
    let new = |request, statement, transaction| {
        LockHead::new(&key(57, request), statement, transaction, "LCK_M_X", "PAGE: 5:1:512").map(|_| ())
    };
    assert_eq!(new(true, Some(&known), "4711"), Ok(()));
    assert_eq!(new(false, Some(&known), "4711"), Err(UnknownTaker::NoStatement), "an idle session");
    assert_eq!(new(true, None, "4711"), Err(UnknownTaker::NoStatement));
    assert_eq!(new(true, Some(&known), "none"), Err(UnknownTaker::Unclear));
    let idle = |time| LockHead::idle(&key(57, false), time, "4711", "LCK_M_X", "PAGE: 5:1:512").map(|_| ());
    assert_eq!(idle(LOGIN), Ok(()));
    assert_eq!(idle("yesterday"), Err(UnknownTaker::Unclear));
}

#[test]
fn the_locks_are_listed_once_and_only_after_the_counter() {
    let sql = sql::query();
    assert_eq!(sql.matches("sys.dm_tran_locks").count(), 1);
    let place = |part: &str| sql.find(part).unwrap_or_else(|| panic!("{part}"));
    assert!(place("Lock Blocks") < place("IF @held<=@most") && place("IF @held<=@most") < place("sys.dm_tran_locks"));
    // The request is looked at before the first view that is about its transaction, and again after the last.
    assert!(place("INSERT @request") < place("Lock Blocks") && place("INSERT @fact") < place("AS still_runs"));
    assert!(place("INSERT @cursor") < place("AS still_runs") && place("INSERT @fact") < place("AS still_idle"));
}

/// Another error than a missing right must not look like one. Only the start of a request may also fail because the login
/// has no access to the database (916), which Azure says to everybody but the owner.
#[test]
fn only_a_missing_right_is_caught() {
    let sql = sql::query();
    let missing = "\n IF ERROR_NUMBER() NOT IN(229,230,262,297,300,371,15247";
    let mut tried = sql.split("BEGIN TRY").skip(1).collect::<Vec<_>>();
    let start =
        tried.iter().position(|part| part.contains("sys.dm_exec_input_buffer")).expect("the start of a request");
    assert!(tried.remove(start).contains(&format!("BEGIN CATCH{missing},916) THROW;")));
    assert!(tried.len() >= 2);
    for part in tried {
        assert!(part.contains(&format!("BEGIN CATCH{missing}) THROW;")), "{part}");
    }
    assert_eq!(sql.matches("BEGIN CATCH").count(), sql.matches("BEGIN TRY").count());
}
