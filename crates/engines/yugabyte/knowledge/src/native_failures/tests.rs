use super::*;
use crate::{
    evidence::YugabyteFact,
    family::server_log::{FailureKind, StructuredFormat, words},
};
use culprit_model::{AdviceDisclosure, plan::NativeLogLimits};
use culprit_protocol::{
    SamplePayload,
    own_failures::OwnFailures,
    own_logs::{LogPage, OwnLogs},
};
use serde_json::{Value, json};

type Own = YugabyteFact<()>;

const ENDED: &str = "1f4c4a0f-3a41-4c5e-9d5b-0f6a2f1f9e01";
const FIRST: &str = "7be0a7c6-5f0c-47e9-8d3f-52a1b7c4d902";
const SECOND: &str = "c2d9e4b8-0a17-4f63-b1c5-6e8f90a1b203";

/// As a node of 2026.1.2.0 wrote it. The server ends the newest one, wherever it stands in the circle.
fn circle(transactions: &[&str]) -> String {
    let circle: String = transactions.iter().map(|id| format!("<1767182400000000>{id}->")).collect();
    format!("Transaction {ENDED} aborted due to a deadlock: {circle}: kDeadlock [read committed]")
}

/// The line of a node, as its JSON log has it.
fn line(message: &str, detail: Option<&str>) -> Value {
    json!({
        "timestamp": "2026-12-31 12:00:00.123 UTC", "user": "batch", "dbname": "shop", "pid": 4_820,
        "remote_host": "10.0.0.9", "remote_port": 51_710, "session_id": "6915c000.12d4", "line_num": 3, "ps": "UPDATE",
        "session_start": "2026-12-31 11:30:00 UTC", "vxid": "4/42", "txid": 0, "error_severity": "ERROR",
        "state_code": "40P01", "message": message, "detail": detail,
        "statement": "UPDATE stock SET amount = 3 WHERE article = 4711", "application_name": "nightly-import",
        "backend_type": "client backend", "query_id": 0,
    })
}

fn failure(line: &Value) -> YugabyteLogFailureObservation {
    let format = <Own as OwnLogs<()>>::FORMATS.iter().find(|format| format.names.option == "yugabyte-json").unwrap();
    let written = format!("{line}\n");
    let page = LogPage {
        bytes: written.as_bytes(),
        limits: NativeLogLimits::default(),
        last: false,
        epoch: "2026-12-31T11:00:00Z",
        is_vouched_for: true,
    };
    let page = (format.follow.as_ref().expect("a collector can follow it").next)(&page).unwrap();
    let [(key, fact)] = page.rows.as_slice() else { panic!("one failure") };
    let failure = fact.event().unwrap();
    assert_eq!(*key, failure.key().unwrap());
    assert!(fact.matches_sample_key(key) && !fact.matches_sample_key("another"));
    failure.clone()
}

const LIMIT: &str = "For a deadlock, the log of a YugabyteDB node has only the IDs of the other transactions. It doesn't say \
                     which sessions they belonged to or what they ran.";

fn limitations(failure: &YugabyteLogFailureObservation) -> Vec<String> {
    let batch = YugabyteLogFailuresSnapshot {
        source: "server-log".into(),
        observed_from: "2026-12-31T12:00:00Z".into(),
        observed_until: "2026-12-31T12:01:00Z".into(),
        observations: vec![failure.clone()],
        resource: None,
    };
    let said = (words::view(&batch).limitations)(&batch.observations);
    said.iter().map(|text| text.localized().text().to_owned()).collect()
}

#[test]
fn a_deadlock_names_the_session_that_was_ended_and_the_transactions_of_the_others() {
    let said = circle(&[SECOND, ENDED, FIRST]);
    let of_a_session = format!("[session level txn]{FIRST}");
    let mut ids = BTreeSet::new();
    for said in [said.clone(), said.replace(&format!("<1767182400000000>{FIRST}"), &of_a_session)] {
        let failure = failure(&line("deadlock detected", Some(&said)));
        let deadlock = failure.deadlock.as_ref().expect("what the node says of it");
        assert_eq!(deadlock.transactions, [ENDED, FIRST, SECOND]);

        let graph = deadlock.graph(&failure);
        let [ended] = graph.processes.as_slice() else { panic!("nobody knows the sessions of the others") };
        assert!(ended.victim && graph.resources.is_empty());
        let participant =
            |(victim, id): (bool, &str)| DeadlockParticipant { victim, numbers: vec![("transaction", id.to_owned())] };
        let participants = [(true, ENDED), (false, FIRST), (false, SECOND)].map(participant).into();
        assert_eq!(graph.id, DeadlockIdentity { at: None, participants, locks: Vec::new() }.id());
        let who = [&ended.login, &ended.application, &ended.host].map(|name| name.as_deref().unwrap());
        assert_eq!(who, ["batch", "nightly-import", "10.0.0.9"]);
        let where_it_was = [&ended.database, &ended.session].map(|name| name.as_deref().unwrap());
        assert_eq!(where_it_was, ["shop", "4820"]);
        assert_eq!(ended.statement.as_deref(), Some("UPDATE stock SET amount = ? WHERE article = ?"));
        assert_eq!(
            deadlock.explanation().render(),
            format!(
                "Transaction {ENDED} and 2 others waited for each other, so YugabyteDB ended this one. \
                 The others are {FIRST} and {SECOND}."
            )
        );
        ids.insert(graph.id);
        assert!(limitations(&failure).contains(&LIMIT.to_owned()));
        let without = YugabyteLogFailureObservation { deadlock: None, ..failure };
        assert!(!limitations(&without).contains(&LIMIT.to_owned()), "nothing is missing of a deadlock");
    }
    assert_eq!(ids.len(), 1, "the same deadlock");
    let failure = failure(&line("deadlock detected", Some(&circle(&[ENDED, FIRST]))));
    assert!(!ids.contains(&failure.deadlock.as_ref().unwrap().graph(&failure).id), "another one");
}

#[test]
fn what_is_no_whole_circle_is_a_deadlock_that_the_log_does_not_explain() {
    let unreadable = circle(&[ENDED, FIRST]).replace(&format!("<1767182400000000>{FIRST}"), "<DECODE_ERROR>");
    let without_the_ended_one = circle(&[FIRST, SECOND]);
    let cut = format!("Transaction {ENDED} aborted due to a deadlock: : kDeadlock [read committed]");
    // Nobody but sessions with application locks was in this one, and the node says of none that it was ended.
    let of_sessions = format!("Increment version for txns in deadlock cycle [session level txn]{FIRST}->");
    let circles =
        [unreadable, without_the_ended_one, cut, of_sessions, circle(&[ENDED]), circle(&[ENDED, FIRST, FIRST])];
    for said in circles.iter().map(|said| Some(said.as_str())).chain([None]) {
        let failure = failure(&line("deadlock detected", said));
        assert!(failure.deadlock.is_none(), "{said:?}");
        assert_eq!(failure.kind(), FailureKind::Deadlock, "it's still a failure");
    }
    let crowd: Vec<_> = (0..=MAX_PARTICIPANTS).map(|at| format!("1f4c4a0f-3a41-4c5e-9d5b-0f6a2f1f{at:04x}")).collect();
    let circle = |many: &[String]| {
        let circle: String = many.iter().map(|id| format!("<1>{id}->")).collect();
        YugabyteLogDeadlock::told_by(&format!("Transaction {} aborted due to a deadlock: {circle}", many[0]))
    };
    assert!(circle(&crowd[1..]).is_some());
    assert!(circle(&crowd).is_none(), "an incident can't name so many");
}

/// Some releases write their own code into the log, and the application gets the one of PostgreSQL.
#[test]
fn a_code_of_the_node_is_the_one_that_the_application_got() {
    let detail = circle(&[ENDED, FIRST]);
    let coded = |code: &str| {
        let mut line = line("deadlock detected", Some(&detail));
        line["state_code"] = json!(code);
        failure(&line)
    };
    assert_eq!(coded("YB004"), coded("40P01"));
    for conflict in ["YB001", "YB002", "YB003"] {
        assert_eq!(coded(conflict), coded("40001"));
        assert!(coded(conflict).deadlock.is_none());
    }
    assert_eq!(coded("YB010").sql_state, "YB010", "nobody has said what this one is to the application");
}

/// A saved report says what somebody else may have changed.
#[test]
fn a_saved_deadlock_is_checked_again() {
    let known = failure(&line("deadlock detected", Some(&circle(&[ENDED, FIRST]))));
    assert!(known.is_valid());
    for transactions in
        [vec![ENDED], vec![ENDED, ENDED], vec![ENDED, "the other one"], vec![ENDED, &FIRST.to_uppercase()]]
    {
        let mut changed = known.clone();
        changed.deadlock =
            Some(YugabyteLogDeadlock { transactions: transactions.iter().map(|id| (*id).to_owned()).collect() });
        assert!(!changed.is_valid(), "{transactions:?}");
    }
}

#[test]
fn both_layouts_say_when_the_file_began() {
    let formats = <Own as OwnLogs<()>>::FORMATS;
    assert_eq!(formats.iter().map(|format| format.names.option).collect::<Vec<_>>(), ["yugabyte-json", "yugabyte-csv"]);
    let json = "{\"timestamp\":\"2026-12-31 12:00:00.123 UTC\",\"user\":\"batch\"}\n".to_owned();
    let csv = format!("2026-12-31 12:00:00.123 UTC{}\n", ",".repeat(StructuredFormat::Csv.columns().len() - 1));
    for (format, file) in formats.iter().zip([json, csv]) {
        let began = (format.follow.as_ref().unwrap().began)(file.as_bytes());
        assert_eq!(began, Some("2026-12-31 12:00:00.123 UTC"), "{}", format.names.option);
    }
}

/// Whoever shares a log that somebody supplied shares nothing that a collector read on a node.
#[test]
fn only_a_supplied_log_is_shared_as_a_file() {
    let original = failure(&line("deadlock detected", Some(&circle(&[ENDED, FIRST]))));
    let resource = crate::statements::node_member("aaaaaaaa111122223333bbbbbbbbbbbb");
    assert!(resource.is_some());
    let batch = |resource| YugabyteLogFailuresSnapshot {
        source: "server-log".into(),
        observed_from: "2026-12-31T12:00:00Z".into(),
        observed_until: "2026-12-31T12:01:00Z".into(),
        observations: vec![original.clone()],
        resource,
    };
    for disclosure in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
        let share = |resource| {
            let mut fact = Own::LogFailures(Box::new(batch(resource)));
            <Own as OwnLogs<()>>::share_log_file(&mut fact, disclosure)
        };
        assert_eq!([share(None), share(resource.clone())], [true, false], "{disclosure:?}");
    }
}
