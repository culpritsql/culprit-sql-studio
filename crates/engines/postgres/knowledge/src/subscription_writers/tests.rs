use super::*;
use crate::{
    fixtures::scripted::{AT, BACKEND, row},
    replication_errors::PostgresErrorReading,
    transaction_metadata::test_support::{context, receipt},
};
use culprit_model::{
    Counter, SourceState, derived_diagnosis::DerivedParticipantRole as Role, native_counters::NativeCounterSet,
    plan::digest, replication::NativeReplicationSample,
};
use culprit_protocol::{
    NativeRecordIdentity, SamplePayload,
    activity::{ActivityRequestFocus, RequestPoint},
    derived_diagnosis::responsibility::Responsibility,
    source_read::SnapshotReceipts,
    text_query::Row,
};
use std::{collections::BTreeMap, convert::Infallible};

const GRAMMAR: fn() -> &'static GrammarProfile = || culprit_postgres_portable::PROFILE.grammar();

/// What is known of the row, whoever writes there now.
const THE_ROW: &str = "Together with the errors, the server counted rows that were there already when the subscription \
                       wanted to write them. Such a row comes from a transaction that has ended, and PostgreSQL doesn't keep \
                       whose it was. The server log names the table and the key. If track_commit_timestamp is on, it also \
                       says when the row was written and by which subscription.";

/// When the server had counted the conflicts, and a transaction that was open already then.
const COUNTED: &str = "2026-11-15T09:59:00Z";
const BEGAN: &str = "2026-11-15T09:00:00.000000Z";

pub(crate) fn orders() -> StoppedSubscription {
    StoppedSubscription {
        id: "73".into(),
        name: "orders".into(),
        conflicts: vec![Conflict::InsertExists],
        counted_at: COUNTED.into(),
    }
}

/// The row about the subscription itself.
pub(crate) fn asked(name: Option<&str>) -> Row {
    row(&[("kind", Some("asked")), ("subscription", name), ("enabled", Some("true")), ("observed", Some(AT))])
}

pub(crate) fn session(pid: &str, application: &str, tables: &[&str], count: &str) -> Row {
    session_since(BEGAN, (pid, application), tables, count)
}

fn session_since(began: &str, (pid, application): (&str, &str), tables: &[&str], count: &str) -> Row {
    let statement = "UPDATE app.orders SET total = 4711 WHERE id = 1";
    row(&[
        ("kind", Some("session")),
        ("pid", Some(pid)),
        ("observed", Some(AT)),
        ("tables", Some(count)),
        ("names", Some(&serde_json::to_string(tables).unwrap())),
        ("login", Some("batch")),
        ("application", Some(application)),
        ("host", Some("10.2.3.4")),
        ("started", Some(BACKEND)),
        ("began", Some(began)),
        ("statement", Some(statement)),
        ("statement_bytes", Some(&statement.len().to_string())),
        ("statement_cut", Some("false")),
    ])
}

fn worker_of(name: &str) -> Row {
    row(&[
        ("kind", Some("session")),
        ("pid", Some("91")),
        ("subscription", Some(name)),
        ("enabled", Some("true")),
        ("tables", Some("1")),
        ("names", Some(r#"["app.orders"]"#)),
        ("login", Some("owner")),
        ("application", Some("")),
        ("started", Some(BACKEND)),
        ("began", Some(BEGAN)),
    ])
}

fn other(name: &str, enabled: &str) -> Row {
    row(&[
        ("kind", Some("subscription")),
        ("subscription", Some(name)),
        ("enabled", Some(enabled)),
        ("tables", Some("1")),
        ("names", Some(r#"["app.orders"]"#)),
    ])
}

fn read(rows: &[Row]) -> (SubscriptionWriters, StateSourceCoverage) {
    SubscriptionWriters::decode(orders(), rows, GRAMMAR()).unwrap()
}

/// What the server says about the subscription and these others.
pub(crate) fn read_with(others: &[Row]) -> (SubscriptionWriters, StateSourceCoverage) {
    let own = [asked(Some("orders"))];
    read(&[&own[..], others].concat())
}

fn said(writers: &SubscriptionWriters) -> Vec<String> {
    writers.words().iter().map(|message| message.render()).collect()
}

pub(crate) fn counted(error: PostgresReplicationError, conflicts: &[(Conflict, u64)]) -> PostgresErrorInterval {
    let reading = |id: &str, at: &str, errors, conflicts: BTreeMap<_, _>| PostgresErrorReading {
        reference: receipt(
            id,
            NativeRecordIdentity::Operational { source: error.native_source().into(), key: digest(b"73") },
        ),
        observed_at: at.into(),
        value: Counter::new(errors),
        subscription_conflicts: conflicts,
    };
    let zero = conflicts.iter().map(|(kind, _)| (*kind, Counter::new(0))).collect();
    let after = conflicts.iter().map(|(kind, count)| (*kind, Counter::new(*count))).collect();
    PostgresErrorInterval {
        error,
        member: digest(b"member"),
        subject: "orders".into(),
        reset_at: Some("2026-11-15T07:00:00Z".into()),
        before: reading("before", "2026-11-15T09:00:00Z", 4, zero),
        after: reading("after", COUNTED, 7, after),
    }
}

#[test]
fn only_a_row_that_was_there_already_asks_who_else_writes_there() {
    let apply = PostgresReplicationError::Apply;
    let asks = |error, conflicts: &[_]| StoppedSubscription::of(&counted(error, conflicts), "73");
    assert_eq!(asks(apply, &[(Conflict::InsertExists, 3)]), Some(orders()));
    let two = asks(apply, &[(Conflict::MultipleUnique, 1), (Conflict::UpdateExists, 2)]).unwrap();
    assert_eq!(two.conflicts, [Conflict::UpdateExists, Conflict::MultipleUnique]);
    // PostgreSQL 15 to 17 count no conflicts, and after these the worker goes on.
    for conflicts in [&[][..], &[(Conflict::InsertExists, 0)], &[(Conflict::UpdateMissing, 3)]] {
        assert_eq!(asks(apply, conflicts), None, "{conflicts:?}");
        assert!(!counted(apply, conflicts).stopped_at_a_row());
    }
    assert_eq!(StoppedSubscription::of(&counted(apply, &[(Conflict::InsertExists, 3)]), "orders"), None, "no ID");
}

#[test]
fn a_session_and_a_worker_are_named_with_the_tables_that_they_write_to() {
    let rows = [
        asked(Some("orders")),
        session("77", "nightly-import", &["app.items", "app.lines", "app.orders"], "5"),
        worker_of("returns"),
        other("returns", "true"),
        other("archive", "false"),
    ];
    let (writers, coverage) = read(&rows);
    assert_eq!((coverage.state, coverage.records), (SourceState::Collected, 1));
    let since = format!("in a transaction that has been open since {}.", writers.sessions[0].transaction_began_at);
    assert_eq!(
        said(&writers),
        [
            THE_ROW.to_owned(),
            "The subscription returns fills app.orders of this subscription, too. It can have written the row.".into(),
            "The subscription archive fills app.orders of this subscription, too, but it is switched off now. It can \
             have written the row."
                .into(),
            format!(
                "nightly-import, batch@10.2.3.4 (process 77) writes to app.items, app.lines, app.orders and 2 other \
                 tables of this subscription too, {since} An earlier transaction of the same application can have \
                 written the row."
            ),
            format!(
                "The subscription returns writes to app.orders of this subscription too, {since} An earlier one can \
                 have written the row."
            ),
            "Nothing shows which of these 3 it was.".into(),
        ]
    );
}

/// A worker writes for its subscription, so both are one candidate. They count as two if the server doesn't list that
/// subscription.
#[test]
fn a_subscription_and_its_worker_are_counted_once() {
    let which = |worker: &str| {
        let (writers, _) = read(&[asked(Some("orders")), worker_of(worker), other("returns", "true")]);
        said(&writers)
            .iter()
            .filter(|text| text.starts_with("Nothing shows which of these"))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(which("returns"), [""; 0]);
    assert_eq!(which("invoices"), ["Nothing shows which of these 2 it was."]);
}

/// The worker waits for a transaction that is still open, so the row is never from the one that a session has open now.
#[test]
fn the_only_session_is_likely_and_its_open_transaction_is_not_to_blame() {
    let named = answer(&[asked(Some("orders")), session("77", "nightly-import", &["app.orders"], "1")]);
    let said = said(&named.writers);
    assert_eq!(said.len(), 2, "{said:#?}");
    assert_eq!(said[0], THE_ROW);
    assert!(said[1].starts_with("nightly-import, batch@10.2.3.4 (process 77) writes to app.orders "), "{}", said[1]);
    assert!(
        said[1].ends_with(" An earlier transaction of the same application can have written the row."),
        "{}",
        said[1]
    );
    // The case says of such a participant that it likely contributed, and that nothing proves it.
    let incident = named.retained_explanation().unwrap();
    let [writer] = incident.participants.entries.as_slice() else { panic!("one session") };
    assert!(writer.is(Role::Contributor) && writer.was_only_at_affected_object());
}

/// The server leaves such a transaction out itself. An answer that has one isn't used.
#[test]
fn a_transaction_that_began_after_the_last_conflict_does_not_count() {
    let sql = query();
    assert!(sql.contains("a.xact_start<=($1::text[])[2]::timestamptz"), "{sql}");
    let decode = |began: &str| {
        let writer = session_since(began, ("77", "nightly-import"), &["app.orders"], "1");
        SubscriptionWriters::decode(orders(), &[asked(Some("orders")), writer], GRAMMAR())
    };
    assert!(decode(COUNTED).is_ok());
    assert_eq!(decode("2026-11-15T09:59:00.000001Z").err().unwrap().code, invalid().code);
}

#[test]
fn nobody_there_is_said_in_plain_words_with_the_way_to_the_log() {
    for rows in [vec![asked(Some("orders"))], vec![asked(Some("orders")), other("returns", "true")]] {
        let (writers, _) = read(&rows);
        let said = said(&writers);
        assert_eq!(said[0], THE_ROW);
        let last = said.last().unwrap();
        assert!(
            last.contains("no other session had a transaction that writes to a table of orders and was open already"),
            "{last}"
        );
    }
}

/// PostgreSQL 15 to 17 count no conflicts, so nobody asks there, and this is all that the incident can say.
#[test]
fn without_a_counted_conflict_the_incident_points_to_the_server_log() {
    let counted = counted(PostgresReplicationError::Apply, &[]);
    assert_eq!(StoppedSubscription::of(&counted, "73"), None);
    let Responsibility::OneOf { unknown, .. } = crate::who::REPLICATION_ERRORS else {
        panic!("a session can be named")
    };
    let said = unknown().render();
    assert!(
        said.starts_with("PostgreSQL only counts these errors. The server log names the table and the key"),
        "{said}"
    );
}

#[test]
fn an_answer_that_does_not_hold_everybody_says_so() {
    let mut rows = vec![asked(Some("orders"))];
    rows.extend((1..=MAX_SUBSCRIPTION_WRITERS).map(|pid| session(&pid.to_string(), "app", &["app.orders"], "1")));
    assert!(read(&rows).1.complete_scope);
    rows.push(session("99", "app", &["app.orders"], "1"));
    let (writers, coverage) = read(&rows);
    assert_eq!(writers.sessions.len(), MAX_SUBSCRIPTION_WRITERS);
    assert_eq!((coverage.state, coverage.stopped), (SourceState::Partial, Some(CollectionStop::RowLimit)));
}

#[test]
fn a_subscription_that_somebody_changed_meanwhile_is_not_mixed_up_with_the_old_one() {
    let decode = |rows: &[Row]| SubscriptionWriters::decode(orders(), rows, GRAMMAR()).err().unwrap();
    for name in [None, Some("invoices")] {
        assert_eq!(decode(&[asked(name)]).code, CollectionStop::SourceChanged.error().code);
    }
    let invalid = invalid().code;
    assert_eq!(decode(&[]).code, invalid);
    assert_eq!(decode(&[session("77", "app", &["app.orders"], "1")]).code, invalid, "nothing about the subscription");
    let more_names_than_tables = session("77", "app", &["app.items", "app.orders"], "1");
    assert_eq!(decode(&[asked(Some("orders")), more_names_than_tables]).code, invalid);
}

#[test]
fn a_shared_copy_keeps_the_names_and_hides_the_values() {
    let (mut writers, _) = read(&[asked(Some("orders")), session("77", "nightly-import", &["app.orders"], "1")]);
    writers.redact(GRAMMAR());
    let [writer] = writers.sessions.as_slice() else { panic!() };
    assert_eq!(writer.client.application.as_deref(), Some("nightly-import"));
    let shown = writer.statement.as_ref().unwrap().shown_text().unwrap();
    assert!(shown.starts_with("UPDATE app.orders SET total") && !shown.contains("4711"), "{shown}");
}

/// What the incident keeps, from a read at the time of the fixture.
pub(crate) fn answer(rows: &[Row]) -> SubscriptionWritersAnswer {
    let (writers, coverage) = read(rows);
    let basis = counted(PostgresReplicationError::Apply, &[(Conflict::InsertExists, 3)]).after.reference;
    let key =
        NativeRecordIdentity::Operational { source: SUBSCRIPTION_WRITERS_SOURCE.into(), key: writers.key().unwrap() };
    let observation = receipt("result", key);
    let receipts = SnapshotReceipts {
        basis,
        basis_context: context("2026-11-15T09:59:00Z"),
        result: observation.capture_ref(),
        result_context: context(AT),
        source_state: coverage.state,
    };
    SubscriptionWritersAnswer::from_row(receipts, (&observation, &writers)).unwrap()
}

#[test]
fn the_incident_names_the_session_as_one_that_had_a_part_and_nobody_else() {
    let named = answer(&[
        asked(Some("orders")),
        session("77", "nightly-import", &["app.orders"], "1"),
        other("returns", "true"),
    ]);
    let incident = named.retained_explanation().unwrap();
    let [writer] = incident.participants.entries.as_slice() else { panic!("only the session has a part") };
    assert!(writer.is(Role::Contributor) && writer.was_only_at_affected_object());
    assert!(incident.limitations.is_empty());
    let nobody = answer(&[asked(Some("orders")), other("returns", "true")]).retained_explanation().unwrap();
    assert!(nobody.participants.is_empty());
    assert_eq!(nobody.limitations.len(), 1);
}

#[test]
fn the_statement_never_reads_how_a_subscription_connects() {
    let sql = query();
    assert!(!sql.contains("subconninfo") && !sql.contains("s.*"), "{sql}");
    assert!(sql.ends_with("LIMIT 18"), "{sql}");
    assert!(sql.contains("pg_catalog.octet_length(a.query)<=4096"), "a longer text stays on the server: {sql}");
    let values = ["($1::text[])[1]::oid", "($1::text[])[2]::timestamptz"].map(|value| sql.matches(value).count());
    assert_eq!(sql.matches("$1").count(), values.iter().sum::<usize>(), "the ID and the time are values");
}

/// An archive can be damaged. An answer counts only if each part of it can be true.
#[test]
fn an_answer_with_a_part_that_cannot_be_true_is_refused() {
    type Change = fn(&mut SubscriptionWriters);
    let whole = read_with(&[session("77", "import", &["app.orders"], "1"), other("returns", "true")]).0;
    assert!(whole.is_valid());
    let changes: [(&str, Change); 19] = [
        ("no ID", |read| read.subscription.id = "0".into()),
        ("another way to write its ID", |read| read.subscription.id = "073".into()),
        ("no name", |read| read.subscription.name.clear()),
        ("no conflict", |read| read.subscription.conflicts.clear()),
        ("a conflict after which the worker goes on", |read| {
            read.subscription.conflicts = vec![Conflict::UpdateMissing];
        }),
        ("a conflict twice", |read| read.subscription.conflicts = vec![Conflict::InsertExists; 2]),
        ("counted at no time", |read| {
            read.sessions.clear();
            read.subscription.counted_at = "yesterday".into();
        }),
        ("read before they were counted", |read| {
            read.sessions.clear();
            read.observed_at = "2026-11-15T09:58:00Z".into();
        }),
        ("no process", |read| read.sessions[0].session.id = "0".into()),
        ("no start of its session", |read| read.sessions[0].session.generation.clear()),
        ("a session from later", |read| read.sessions[0].session.generation = "2026-11-15T10:00:01Z".into()),
        ("a transaction from later", |read| read.sessions[0].transaction_began_at = AT.into()),
        ("an application that a new record would cut", |read| {
            let stored = format!("\"{}\"", "x".repeat(culprit_model::ClientName::MOST_BYTES + 1));
            read.sessions[0].client.application = serde_json::from_str(&stored).unwrap();
        }),
        ("a worker of no subscription", |read| read.sessions[0].subscription = Some(String::new())),
        ("a session that writes to no table", |read| {
            read.sessions[0].tables = SharedTables { names: vec![], count: 0 };
        }),
        ("a table without a name", |read| read.sessions[0].tables.names[0].clear()),
        ("more names than a row holds", |read| {
            read.sessions[0].tables = SharedTables { names: vec!["app.orders".into(); NAMED_TABLES + 1], count: 9 };
        }),
        ("more than an answer holds", |read| {
            read.subscriptions = vec![read.subscriptions[0].clone(); MAX_SUBSCRIPTION_WRITERS];
        }),
        ("another subscription without a name", |read| read.subscriptions[0].name.clear()),
    ];
    for (what, change) in changes {
        let mut read = whole.clone();
        change(&mut read);
        assert!(!read.is_valid(), "{what}");
    }

    type Fact = crate::facts::PostgresFact<
        crate::timescale::jobs::acquisition::JobRow,
        (),
        crate::backend_activity::BackendPoint,
        ActivityRequestFocus<RequestPoint<Infallible, Infallible>>,
        NativeCounterSet,
        NativeReplicationSample,
    >;
    let mut broken = whole.clone();
    broken.subscriptions[0].name.clear();
    let [whole, broken] = [whole, broken].map(|read| Fact::SubscriptionWriters(Box::new(read)));
    assert!(whole.valid_sample_from(SUBSCRIPTION_WRITERS_SOURCE) && !whole.valid_sample_from("another"));
    assert!(!broken.valid_sample_from(SUBSCRIPTION_WRITERS_SOURCE));
}

#[test]
fn an_answer_comes_from_the_server_of_the_incident_and_is_about_its_subscription() {
    let whole = answer(&[asked(Some("orders"))]);
    let mut of_another_run = whole.clone();
    of_another_run.basis_context.partition = culprit_protocol::SourcePartition::Target;
    let mut without_a_row = whole.clone();
    without_a_row.source_state = SourceState::Empty;
    let mut another_row = whole.clone();
    another_row.writers.subscription.name = "returns".into();
    let mut at_another_time = whole.clone();
    at_another_time.result_context = context("2026-11-15T10:00:01Z");
    for wrong in [of_another_run, without_a_row, another_row, at_another_time] {
        assert!(!wrong.is_valid(), "{wrong:?}");
    }
    let mut elsewhere = context(AT);
    let culprit_protocol::CollectionTarget::Database(database) = &mut elsewhere.target else { panic!("a database") };
    database.engine = culprit_model::EngineId::from_static("another");
    assert!(whole.writers.matches_read(&context(AT)) && !whole.writers.matches_read(&elsewhere));
}
