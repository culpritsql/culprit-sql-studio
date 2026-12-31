use super::*;
use crate::family::server_log::{FailureKind, NativeLogLimits, ParsedLogBatch, StructuredFormat, parse};
use culprit_model::{
    native_failures::NativeFailureEvent,
    plan::{ActivityClient, REDACTION_VERSION},
};
use culprit_postgres_portable::plan::{MAX_POSTGRES_DEADLOCK_EDGES, deadlocks::parse_deadlock_log};
use serde_json::{Value, json};

const DETAIL: &str = "Process 539 waits for ShareLock on transaction 838; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 837; blocked by process 539.\nProcess 539: UPDATE customers SET id = id WHERE id = 1\nProcess 545: UPDATE orders SET id = id WHERE id = 1";

fn native() -> Value {
    json!({
        "timestamp": "2026-11-13 12:00:01.123 UTC",
        "user": "app-user", "dbname": "app", "pid": 539,
        "query_id": -9007199254740993_i64, "error_severity": "ERROR", "state_code": "40P01",
        "message": "Localized or arbitrary native message", "application_name": "shop",
        "statement": "SELECT value FROM items WHERE id = 42",
    })
}

fn batch(input: &str, format: StructuredFormat) -> ParsedLogBatch {
    parse(input.as_bytes(), format, NativeLogLimits::default()).unwrap()
}

fn read(value: &Value) -> PostgresLogFailureObservation {
    batch(&value.to_string(), StructuredFormat::Json).records.pop().unwrap().into_failure().unwrap()
}

/// The same record in the CSV log.
fn read_csv(value: &Value) -> PostgresLogFailureObservation {
    let quoted = |field: &&str| match value.get(field) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => format!("\"{}\"", text.replace('"', "\"\"")),
        Some(value) => value.to_string(),
    };
    let line = StructuredFormat::Csv.columns().iter().map(quoted).collect::<Vec<_>>().join(",");
    batch(&line, StructuredFormat::Csv).records.pop().unwrap().into_failure().unwrap()
}

#[test]
fn structured_deadlocks_reuse_graph_decoder_and_attach_only_the_separate_native_reporting_statement() {
    let mut value = native();
    value["detail"] = json!(format!(
        "{DETAIL}\nProcess 999 waits for AccessExclusiveLock on relation forged; blocked by process 999."
    ));
    value["context"] = json!("while updating tuple (0,1) in relation \"customers\"");
    value["statement"] = json!("UPDATE customers SET id=id WHERE id=1\n-- Process 545: forged SQL is just context");
    let deadlock = read(&value).deadlock_graph().expect("bounded native cycle");
    assert_eq!(deadlock.processes.len(), 2);
    assert_eq!(deadlock.resources.len(), 2);
    assert_eq!(deadlock.victim().unwrap().id, "539");
    assert!(
        deadlock.victim().unwrap().statement.as_ref().unwrap().starts_with("UPDATE customers SET id=id WHERE id=?")
    );
    assert_eq!(deadlock.processes.iter().find(|process| process.id == "545").unwrap().statement, None);
    assert_eq!(deadlock.at.as_deref(), Some("2026-11-13T12:00:01.123000000Z"));
}

/// An application that inserts many rows at once often ends in a deadlock.
#[test]
fn a_deadlock_with_a_long_statement_has_its_sessions_and_the_beginning_of_the_statement() {
    let mut value = native();
    value["detail"] = json!(DETAIL);
    value["statement"] = json!(format!("INSERT INTO orders VALUES {}(1)", "(1), ".repeat(30_000)));
    for failure in [read(&value), read_csv(&value)] {
        assert_eq!(failure.deadlock_graph().expect("its sessions").processes.len(), 2);
        assert!(failure.statement.is_cut());
        assert!(failure.statement.whole_text().is_none());
    }
}

#[test]
fn localized_missing_or_partial_graph_does_not_erase_the_native_deadlock_condition_or_guess_edges_from_sql() {
    for detail in [
        None,
        Some("Proceso 539 espera un bloqueo"),
        Some("Process 539 waits for ShareLock on transaction 838; blocked by process 545."),
    ] {
        let mut value = native();
        value["detail"] = json!(detail);
        value["message"] = json!("localized deadlock message");
        value["statement"] = json!(DETAIL);
        let failure = read(&value);
        assert_eq!(failure.kind(), FailureKind::Deadlock);
        assert!(failure.deadlock.is_none());
    }
}

#[test]
fn unqualified_cycles_and_unknown_modes_preserve_the_native_condition_without_a_false_graph() {
    for detail in [
        "Process 539 waits for ShareLock on transaction 1; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 2; blocked by process 545.",
        "Process 539 waits for ShareLock on transaction 1; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 2; blocked by process 539.\nProcess 600 waits for ShareLock on transaction 3; blocked by process 601.\nProcess 601 waits for ShareLock on transaction 4; blocked by process 600.",
        "Process 539 waits for FutureLock on transaction 1; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 2; blocked by process 539.",
    ] {
        let mut value = native();
        value["detail"] = json!(detail);
        let safe = read(&value);
        assert_eq!(safe.kind(), FailureKind::Deadlock);
        assert!(safe.deadlock.is_none());
        assert!(safe.statement.is_available());
        assert!(parse_deadlock_log(&format!("ERROR: deadlock detected\nDETAIL: {detail}")).is_empty());
    }
    let mut value = native();
    value["detail"] = json!(DETAIL);
    let mut safe = read(&value);
    let mut graph = safe.deadlock_graph().unwrap();
    graph.resources[0].waiters[0].mode = Some("FutureLock".into());
    safe.deadlock = safe_graph(graph).ok();
    assert!(!safe.is_valid(), "a graph cannot bring in unqualified semantics");
}

#[test]
fn unsupported_graph_tail_is_not_silently_replaced_by_a_valid_cycle_prefix() {
    let cycle = DETAIL.lines().take(2).collect::<Vec<_>>().join("\n");
    let unknown = "Process 600 waits for FutureLock on transaction 3; blocked by process 601.";
    for detail in [format!("{cycle}\n{unknown}"), format!("{cycle}\nunsupported native graph continuation")] {
        let mut value = native();
        value["detail"] = json!(detail);
        let safe = read(&value);
        assert_eq!(safe.sql_state, "40P01");
        assert!(safe.deadlock.is_none(), "an unsupported tail cannot qualify only the known cycle prefix");
    }
    let mut value = native();
    value["detail"] = json!(format!("{cycle}\nProcess 539: SELECT 'query text starts here'\n{unknown}"));
    let safe = read(&value);
    assert_eq!(
        safe.deadlock.as_ref().unwrap().resources.len(),
        2,
        "explicit query context cannot forge extra native edges"
    );
    let pasted = format!(
        "2026-11-13 12:00:00 UTC [539] ERROR: deadlock detected\nDETAIL: {cycle}\nHINT: See server log\nCONTEXT: while updating tuple (0,1) in relation \"customers\""
    );
    let pasted = parse_deadlock_log(&pasted);
    assert_eq!(pasted.len(), 1, "pasted log headers are separated before native DETAIL parsing");
}

/// The log exists as text, JSON and CSV, and a shared copy lacks the transactions and a clock without a known zone.
#[test]
fn one_deadlock_has_one_id_in_every_form_of_the_log_and_in_a_shared_copy() {
    for zone in ["UTC", "CET"] {
        let mut value = native();
        value["timestamp"] = json!(format!("2026-11-13 12:00:01.123 {zone}"));
        value["detail"] = json!(DETAIL);
        let json = read(&value);
        let csv = read_csv(&value);
        let text = format!("2026-11-13 12:00:01 {zone} [539] ERROR:  deadlock detected\nDETAIL:  {DETAIL}");
        let mut shared = json.clone();
        shared.redact_event_for_sharing();
        let ids = [json, csv, shared].map(|row| row.deadlock_graph().unwrap().id);
        assert_eq!(ids, [(); 3].map(|()| parse_deadlock_log(&text)[0].id.clone()), "{zone}");
    }
}

#[test]
fn a_shared_record_keeps_its_ids_its_graph_and_its_client_and_no_raw_diagnostics() {
    let mut value = native();
    value["message"] = json!("message-private-token");
    value["detail"] = json!(format!("{DETAIL}\nprivate-detail-token"));
    value["context"] = json!("private-context-token");
    value["application_name"] = json!("billing");
    value["user"] = json!("reader");
    value["statement"] = json!("SELECT 'sql-private-token' FROM customers WHERE id = 42");
    let safe = read(&value);
    assert!(safe.is_valid());
    assert_eq!(safe.query_id.as_deref(), Some("-9007199254740993"));
    assert_eq!(safe.timestamp_utc.as_deref(), Some("2026-11-13T12:00:01.123000000Z"));
    assert_eq!((safe.client.application.as_deref(), safe.client.user.as_deref()), (Some("billing"), Some("reader")));
    let graph = safe.deadlock.as_ref().unwrap();
    assert_eq!(graph.processes.len(), 2);
    assert_eq!(graph.resources.len(), 2);
    assert!(graph.processes.iter().find(|process| process.process_id == "539").unwrap().statement.is_some());
    assert!(graph.processes.iter().find(|process| process.process_id == "545").unwrap().statement.is_none());
    let json = serde_json::to_value(safe).unwrap();
    let encoded = json.to_string();
    for private in ["message-private", "private-detail", "private-context", "sql-private"] {
        assert!(!encoded.contains(private), "{private}");
    }
    for derived in ["headline", "explanation", "fixes", "objects", "source", "at"] {
        assert!(json["deadlock"].get(derived).is_none(), "{derived} is derived presentation, not a native fact");
    }
    let mut oversize_clock = native();
    oversize_clock["state_code"] = json!("53200");
    oversize_clock["timestamp"] = json!("x".repeat(65));
    let private = batch(&oversize_clock.to_string(), StructuredFormat::Json).records.pop().unwrap();
    assert!(
        private.into_failure::<PostgresLogDeadlock>().is_err(),
        "safe contract rejects native shape violations without truncation"
    );
}

fn observation() -> PostgresLogFailureObservation {
    PostgresLogFailureObservation {
        position: 0,
        timestamp: "2026-11-13 12:00:01.123 UTC".into(),
        timestamp_utc: Some("2026-11-13T12:00:01.123000000Z".into()),
        sql_state: "53200".into(),
        severity: Some("ERROR".into()),
        database: Some("app".into()),
        process_id: Some("539".into()),
        session_id: Some("6915c000.21b".into()),
        session_start: Some("2026-11-13 11:30:00 UTC".into()),
        session_line_number: Some("7".into()),
        virtual_transaction_id: Some("4/42".into()),
        transaction_id: Some("838".into()),
        query_id: Some("-9007199254740993".into()),
        leader_process_id: Some("0".into()),
        backend_type: Some("client backend".into()),
        client: ActivityClient { application: Some("billing".into()), user: Some("reader".into()), host: None },
        statement: DefinitionPayload::sql_with_grammar(
            "SELECT 'private-token' FROM items WHERE id = 42",
            PROFILE.grammar(),
        ),
        deadlock: None,
    }
}

fn deadlock() -> PostgresLogFailureObservation {
    let mut observation = observation();
    observation.sql_state = "40P01".into();
    let statement = match &observation.statement {
        DefinitionPayload::Available { text, .. } => text.clone(),
        _ => unreachable!("test statement"),
    };
    observation.deadlock = Some(PostgresLogDeadlock {
        id: Digest::sha256(b"deadlock"),
        processes: vec![
            PostgresLogDeadlockProcess {
                process_id: "539".into(),
                victim: true,
                wait_mode: Some("ShareLock".into()),
                statement: Some(statement),
            },
            PostgresLogDeadlockProcess {
                process_id: "545".into(),
                victim: false,
                wait_mode: Some("ShareLock".into()),
                statement: None,
            },
        ],
        resources: vec![
            PostgresLogDeadlockResource {
                native_id: "transaction 838".into(),
                kind: "transaction".into(),
                relation: None,
                holder: "545".into(),
                waiter: "539".into(),
                wait_mode: "ShareLock".into(),
            },
            PostgresLogDeadlockResource {
                native_id: "transaction 837".into(),
                kind: "transaction".into(),
                relation: None,
                holder: "539".into(),
                waiter: "545".into(),
                wait_mode: "ShareLock".into(),
            },
        ],
        pattern: DeadlockPattern::OppositeOrder,
    });
    observation
}

#[test]
fn only_one_closed_cycle_can_qualify_native_participants() {
    assert!(postgres_deadlock_cycle_is_valid([("1", "2"), ("2", "3"), ("3", "1")]));
    for edges in [
        vec![("1", "2"), ("2", "2")],
        vec![("1", "2"), ("2", "3")],
        vec![("1", "2"), ("2", "1"), ("3", "4"), ("4", "3")],
        vec![("1", "2"), ("2", "1"), ("1", "3")],
        vec![("1", "1")],
    ] {
        assert!(!postgres_deadlock_cycle_is_valid(edges));
    }
    let mut row = deadlock();
    row.deadlock.as_mut().unwrap().resources[1].holder = "545".into();
    assert!(!row.is_valid(), "a tail entering a self-loop is not a qualified cycle");
    let mut row = deadlock();
    row.deadlock.as_mut().unwrap().resources[0].wait_mode = "FutureLock".into();
    row.deadlock.as_mut().unwrap().processes[0].wait_mode = Some("FutureLock".into());
    assert!(!row.is_valid(), "unknown native lock semantics remain unsupported graph context");
}

#[test]
fn a_deadlock_names_the_client_of_the_failed_session_and_the_process_of_the_other() {
    let graph = deadlock().deadlock_graph().unwrap();
    let [failed, other] = graph.processes.as_slice() else { panic!("two processes") };
    assert_eq!((failed.session.as_deref(), failed.login.as_deref()), (Some("539"), Some("reader")));
    assert!(failed.victim && failed.statement.is_some() && failed.database.is_some());
    assert_eq!((other.session.as_deref(), other.victim), (Some("545"), false));
    assert!(other.login.is_none() && other.statement.is_none() && other.database.is_none());
    let waits = graph.resources.iter().map(|lock| (&*lock.waiters[0].process, &*lock.holders[0].process));
    assert_eq!(waits.collect::<Vec<_>>(), [("539", "545"), ("545", "539")]);
    assert!(observation().deadlock_graph().is_none());
}

#[test]
fn deadlock_graphs_keep_only_reported_participants_and_separately_attributed_statement() {
    assert!(deadlock().is_valid());
    let mut row = deadlock();
    row.deadlock.as_mut().unwrap().processes[1].statement = Some("SELECT 1".into());
    assert!(!row.is_valid(), "another PID has no established statement or generation");
    let mut row = deadlock();
    row.deadlock.as_mut().unwrap().resources[0].holder = "999".into();
    assert!(!row.is_valid(), "an unresolved/cut graph cannot claim a complete native cycle");
    let mut row = deadlock();
    row.deadlock.as_mut().unwrap().processes[0].wait_mode = Some("AccessExclusiveLock".into());
    assert!(!row.is_valid(), "participant and unique native wait edge must describe the same requested mode");
    let mut row = deadlock();
    row.process_id = Some("545".into());
    assert!(!row.is_valid(), "reporter attribution cannot be reassigned");
    let mut row = deadlock();
    row.sql_state = "53200".into();
    assert!(!row.is_valid(), "error text cannot give an allocation failure a deadlock graph");
    row.deadlock = None;
    assert!(row.is_valid());
}

/// The longest statement that a failure from a server's log keeps.
const LONGEST_STATEMENT: usize = 65_536;

/// An archive can be damaged. A deadlock counts only if each part of it can be true.
#[test]
fn a_deadlock_with_a_part_that_cannot_be_true_is_refused() {
    type Change = fn(&mut PostgresLogDeadlock);
    let changes: [(&str, Change); 13] = [
        ("a lock without a name", |graph| graph.resources[0].native_id.clear()),
        ("a long name", |graph| graph.resources[0].native_id = "x".repeat(MAX_LABEL_BYTES + 1)),
        ("a lock of no kind", |graph| graph.resources[1].kind.clear()),
        ("a long kind", |graph| graph.resources[1].kind = "x".repeat(129)),
        ("a table without a name", |graph| graph.resources[0].relation = Some(String::new())),
        ("a table with a long name", |graph| graph.resources[0].relation = Some("x".repeat(MAX_LABEL_BYTES + 1))),
        ("an unknown mode", |graph| {
            graph.resources[1].wait_mode = "FutureLock".into();
            graph.processes[1].wait_mode = Some("FutureLock".into());
        }),
        ("another mode than the lock", |graph| graph.processes[1].wait_mode = Some("ShareUpdateExclusiveLock".into())),
        ("a process that waits for nothing", |graph| {
            graph.processes[1].process_id = "546".into();
            graph.processes[1].wait_mode = None;
        }),
        ("a process that isn't in the list", |graph| {
            graph.processes.pop();
        }),
        ("a process that is there twice", |graph| {
            let third = PostgresLogDeadlockResource {
                holder: "600".into(),
                waiter: "545".into(),
                ..graph.resources[0].clone()
            };
            graph.resources[0].holder = "545".into();
            graph.resources[1].waiter = "600".into();
            graph.resources.push(third);
            graph.processes.push(graph.processes[1].clone());
        }),
        ("a long statement", |graph| {
            graph.processes[0].statement = Some("x".repeat(LONGEST_STATEMENT + 1));
        }),
        ("no process", |graph| {
            graph.processes.clear();
            graph.resources.clear();
        }),
    ];
    let whole = deadlock().deadlock.unwrap();
    assert!(whole.is_valid());
    for (what, change) in changes {
        let mut graph = whole.clone();
        change(&mut graph);
        assert!(!graph.is_valid(), "{what}");
    }
    let mut longest = whole;
    longest.resources[0].native_id = "x".repeat(MAX_LABEL_BYTES);
    longest.resources[0].kind = "x".repeat(128);
    longest.processes[0].statement = Some("x".repeat(LONGEST_STATEMENT));
    assert!(longest.is_valid());

    let mut row = deadlock();
    let processes = &mut row.deadlock.as_mut().unwrap().processes;
    processes[1].statement = processes[0].statement.clone();
    assert!(!row.is_valid(), "the log has the statement of the failed session only");
}

#[test]
fn native_graph_context_has_independent_count_and_cumulative_byte_limits() {
    let mut row = deadlock();
    let graph = row.deadlock.as_mut().unwrap();
    graph.processes.clear();
    graph.resources.clear();
    for i in 1..=MAX_POSTGRES_DEADLOCK_EDGES {
        let process = (1000 + i).to_string();
        graph.processes.push(PostgresLogDeadlockProcess {
            process_id: process.clone(),
            victim: false,
            wait_mode: Some("ShareLock".into()),
            statement: None,
        });
        graph.resources.push(PostgresLogDeadlockResource {
            native_id: "i".repeat(MAX_LABEL_BYTES),
            kind: "transaction".into(),
            relation: Some("r".repeat(MAX_LABEL_BYTES)),
            holder: (1000 + i % MAX_POSTGRES_DEADLOCK_EDGES + 1).to_string(),
            waiter: process,
            wait_mode: "ShareLock".into(),
        });
    }
    assert!(!row.is_valid(), "individually bounded fields still exceed cumulative graph bytes");
    for resource in &mut row.deadlock.as_mut().unwrap().resources {
        resource.relation = None;
    }
    assert!(row.is_valid(), "native count at the explicit limit remains representable");
    row.deadlock.as_mut().unwrap().processes.push(PostgresLogDeadlockProcess {
        process_id: "9999".into(),
        victim: false,
        wait_mode: None,
        statement: None,
    });
    assert!(!row.is_valid());
}

#[test]
fn a_shared_log_failure_names_its_client_and_leaves_out_the_values_and_the_free_text() {
    let mut row = deadlock();
    let raw = "SELECT 'private-token' FROM items WHERE id = 42";
    row.statement = DefinitionPayload::Available {
        text: raw.into(),
        sha256: culprit_model::Digest::sha256(raw.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    row.deadlock.as_mut().unwrap().processes[0].statement = Some(raw.into());
    assert!(row.is_valid());
    row.redact();
    assert!(row.is_valid());
    let once = row.clone();
    row.redact();
    assert_eq!(row, once, "privacy boundary is idempotent");
    let json = serde_json::to_string(&row).unwrap();
    assert!(!json.contains("private-token"));
    let object = serde_json::to_value(&row).unwrap();
    assert_eq!((&object["client"]["application"], &object["client"]["user"]), (&"billing".into(), &"reader".into()));
    for absent in ["message", "detail", "context", "connection_from", "remote_port"] {
        assert!(object.get(absent).is_none(), "{absent} is not an export field");
    }
    row.database = Some("tenant\napp".into());
    row.deadlock.as_mut().unwrap().resources[0].relation = Some("table\nname".into());
    assert!(row.is_valid(), "quoted native identifiers can contain line breaks without becoming code owners");
}
