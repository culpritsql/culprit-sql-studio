use super::*;
use crate::reads::session::Rec;

const LOGIN: &str = "reader@%";

fn text(value: &str) -> Value {
    Value::from(value)
}

fn who(id: u64) -> Rec {
    Rec::from_values(vec![
        ("connection_id", Value::UInt(id)),
        ("login", text(LOGIN)),
        ("host", text("db-1")),
        ("port", Value::UInt(3306)),
        ("member", text("a")),
        ("observed_second", Value::UInt(1_000)),
        ("uptime", Value::UInt(400)),
        ("limit_ms", Value::UInt(20_000)),
        ("sending_seconds", Value::UInt(60)),
    ])
}

/// The server's answer at this second, after it started at that one.
fn at(second: u64, started: u64) -> Rec {
    who(1).with_fields(&[("observed_second", Value::UInt(second)), ("uptime", Value::UInt(second - started))])
}

fn name(row: Rec) -> RecordedSession {
    let id = row.unsigned("connection_id").unwrap().unwrap();
    session(&[row], id as u32, Flavor::Mysql).unwrap()
}

fn seen(id: u64, idle: bool, asks: bool, lost: bool) -> Rec {
    let fields = [("idle", idle), ("asks", asks), ("lost", lost)];
    Rec::from_values(vec![("connection_id", Value::UInt(id))])
        .with_fields(&fields.map(|(name, value)| (name, Value::Int(value.into()))))
}

fn me() -> Rec {
    seen(1, false, true, false)
}

fn sessions(known: Vec<RecordedSession>, opening: u32) -> RecordedSessions {
    RecordedSessions { opening, known, ..Default::default() }
}

/// What connection 1 is told about connection 7.
fn end(lost: Rec, rows: &[Rec]) -> ReadEnd {
    Question::new(&sessions(vec![name(lost)], 0)).unwrap().answer(Some(&name(who(1))), rows).unwrap()
}

#[test]
fn a_connection_has_a_name_only_if_the_login_and_the_server_agree() {
    let named = |rows: &[Rec], id| session(rows, id, Flavor::Mysql).map(|name| recorded(&name).unwrap());
    let connection = named(&[who(7)], 7).unwrap();
    assert_eq!((connection.id, connection.server.started_second, connection.recorded_second), (7, 600, 1_000));
    assert_eq!(named(&[who((1 << 32) + 7)], 7).unwrap().id, (1 << 32) + 7, "the login only has 32 bits of it");
    assert_eq!(named(&[who(7)], 8), None, "a proxy answered the login");
    assert_eq!(named(&[], 7), None);
    assert_eq!(named(&[who(7).with_fields(&[("uptime", Value::Null)])], 7), None);
    let clock_was_ahead = who(7).with_fields(&[("uptime", Value::UInt(1_001))]);
    assert_eq!(named(&[clock_was_ahead], 7), None, "its start would look like a restart later");
    let without_member = named(&[who(7).with_fields(&[("member", Value::Null)])], 7);
    assert_eq!(without_member.unwrap().server.member, None);
}

#[test]
fn the_limit_is_the_one_that_the_server_reads_back() {
    let limit = |row: Rec, flavor| session(&[row], 7, flavor).expect("the connection has a name in any case").limit();
    for (flavor, ends) in [(Flavor::Mysql, EndsAtLimit::Select), (Flavor::Mariadb, EndsAtLimit::Running)] {
        let expected = StatementLimit { session: 7, ends, statement_ms: 20_000, sending_ms: 60_000 };
        assert_eq!(limit(who(7), flavor), Some(expected));
        for missing in ["limit_ms", "sending_seconds"] {
            assert_eq!(limit(who(7).with_fields(&[(missing, Value::Null)]), flavor), None, "{missing}");
        }
    }
    assert!(identify(Flavor::Mysql, "8.4.0").contains("@@SESSION.max_execution_time AS limit_ms"));
    let seconds = identify(Flavor::Mariadb, "11.8.0-MariaDB");
    assert!(seconds.contains("CAST(@@SESSION.max_statement_time*1000 AS UNSIGNED) AS limit_ms"));
}

#[test]
fn only_a_statement_that_begins_with_select_is_one() {
    for select in ["SELECT 1", " \n select 1", "SELECT\n1"] {
        assert_eq!(kind(select), StatementKind::Select, "{select}");
    }
    let others = ["", "SELEC", "SELECT", "SELECTED x", "SHOW ENGINE INNODB STATUS", "WITH a AS (SELECT 1) SELECT 1"];
    for other in others.into_iter().chain(["EXPLAIN SELECT 1", "/* note */ SELECT 1", "SÉLECT 1"]) {
        assert_eq!(kind(other), StatementKind::Other, "{other}");
    }
}

#[test]
fn a_connection_that_sleeps_or_is_gone_has_ended() {
    assert_eq!(end(who(7), &[me()]), ReadEnd::Ended);
    assert_eq!(end(who(7), &[me(), seen(7, true, false, true)]), ReadEnd::Ended);
    assert_eq!(end(who(7), &[me(), seen(7, false, false, true)]), ReadEnd::Running);
}

#[test]
fn nothing_but_a_clear_answer_ends_a_read() {
    let other = [("host", text("db-2")), ("port", Value::UInt(3307)), ("member", text("b")), ("member", Value::Null)];
    for (field, value) in other {
        let lost = who(7).with_fields(&[(field, value)]);
        assert_eq!(end(lost, &[me()]), ReadEnd::Unknown(EndUnknown::OtherProcess), "{field}");
    }
    let hidden = ReadEnd::Unknown(EndUnknown::Hidden);
    let other_login = || who(7).with_fields(&[("login", text("admin@%"))]);
    assert_eq!(end(other_login(), &[me()]), hidden, "a login sees its own user's connections only");
    assert_eq!(end(other_login(), &[me(), seen(7, false, false, true)]), ReadEnd::Running, "or it has PROCESS");
    assert_eq!(end(who(7), &[]), hidden, "the login doesn't even see itself");
    let question = Question::new(&sessions(vec![name(who(7))], 0)).unwrap();
    assert_eq!(question.answer(None, &[me()]).unwrap(), hidden, "a proxy answered the question");
}

#[test]
fn a_restart_of_the_same_server_ends_a_read() {
    // The connection was written down at second 1,000. Another one has its ID after a restart.
    let rows = || [me(), seen(7, false, false, true)];
    let end = |lost: Rec, me: Rec| {
        Question::new(&sessions(vec![name(lost)], 0)).unwrap().answer(Some(&name(me)), &rows()).unwrap()
    };
    let other = ReadEnd::Unknown(EndUnknown::OtherProcess);
    assert_eq!(end(who(7), at(2_000, 1_002)), ReadEnd::Ended);
    let moved = at(2_000, 1_002).with_fields(&[("host", text("db-2"))]);
    assert_eq!(end(who(7), moved), ReadEnd::Ended, "the same data directory in a new container");
    // The same second, a start that is off by one, and a clock that was set back.
    for started in [1_001, 1_000, 601, 600, 599, 100] {
        assert_eq!(end(who(7), at(2_000, started)), ReadEnd::Running, "{started}");
    }
    let copy = at(2_000, 1_001).with_fields(&[("host", text("db-2"))]);
    assert_eq!(end(who(7), copy), other, "it ran already when the read began");
    let another = at(2_000, 1_002).with_fields(&[("member", text("b"))]);
    assert_eq!(end(who(7), another), other, "a failover");
}

#[test]
fn an_aurora_instance_has_no_name() {
    // Its instances share one storage, so an ID from there could be the one of the instance that ran the read.
    let mysql = identify(Flavor::Mysql, "8.0.39");
    let expected = "IF(EXISTS(SELECT 1 FROM performance_schema.global_variables WHERE VARIABLE_NAME LIKE 'aurora%'),\
                    NULL,@@GLOBAL.server_uuid) AS member";
    assert!(mysql.contains(expected), "{mysql}");
    let mariadb = identify(Flavor::Mariadb, "11.8.3-MariaDB");
    assert!(mariadb.contains("@@GLOBAL.server_uid AS member") && !mariadb.contains("aurora"), "{mariadb}");
}

#[test]
fn a_server_without_a_name_is_the_same_as_long_as_its_start_is() {
    let nameless = |row: Rec| row.with_fields(&[("member", Value::Null)]);
    let end = |me: Rec| {
        let lost = sessions(vec![name(nameless(who(7)))], 0);
        Question::new(&lost).unwrap().answer(Some(&name(nameless(me))), &[self::me()]).unwrap()
    };
    let other = ReadEnd::Unknown(EndUnknown::OtherProcess);
    for started in [599, 600, 601] {
        assert_eq!(end(at(2_000, started)), ReadEnd::Ended, "{started}");
    }
    for started in [598, 602, 1_500] {
        assert_eq!(end(at(2_000, started)), other, "{started}: nothing proves a restart");
    }
    assert_eq!(end(at(2_000, 600).with_fields(&[("port", Value::UInt(3307))])), other);
}

#[test]
fn a_login_that_was_lost_waits_for_the_other_statements_of_culprit() {
    let end = |known, opening, rows: &[Rec]| {
        Question::new(&sessions(known, opening)).unwrap().answer(Some(&name(who(1))), rows).unwrap()
    };
    let other = || seen(5, false, false, false);
    assert_eq!(end(vec![], 1, &[me(), other()]), ReadEnd::Running);
    assert_eq!(end(vec![], 1, &[me()]), ReadEnd::Ended);
    assert_eq!(end(vec![name(who(7))], 1, &[me(), seen(7, true, false, true)]), ReadEnd::Ended);
    // A connection with a name of its own is no reason to wait for others.
    assert_eq!(end(vec![name(who(7))], 0, &[me(), other()]), ReadEnd::Ended);
}

#[test]
fn a_record_that_doesnt_name_every_session_leaves_nothing_to_ask() {
    let unnamed = |sessions: &RecordedSessions| Question::new(sessions).err();
    let known = sessions(vec![name(who(7))], 0);
    assert_eq!(unnamed(&known), None);
    assert_eq!(unnamed(&RecordedSessions { unnamed: true, ..known }), Some(EndUnknown::Unnamed));
    let foreign = RecordedSession::new("something else".into()).unwrap();
    assert_eq!(unnamed(&sessions(vec![foreign], 0)), Some(EndUnknown::Unnamed));
}

#[test]
fn an_answer_has_room_for_every_lost_connection_and_stays_short() {
    let (sql, _, limit) = Question::new(&sessions(vec![], 1)).unwrap().read();
    assert!(sql.ends_with(&format!("LIMIT {limit}")), "{sql}");
    // Beside the lost ones, the connection that asks and another one.
    assert!((RecordedSessions::MAX + 2..=64).contains(&limit), "{limit}");
}

#[test]
fn a_question_has_as_many_parameters_as_a_record_has_sessions() {
    let (sql, parameters, _) = Question::new(&sessions(vec![name(who(7)), name(who(8))], 0)).unwrap().read();
    assert_eq!(sql.matches('?').count(), RecordedSessions::MAX);
    assert_eq!(parameters.len(), RecordedSessions::MAX);
    assert_eq!(parameters[..3], [Value::UInt(7), Value::UInt(8), Value::UInt(0)]);
}
