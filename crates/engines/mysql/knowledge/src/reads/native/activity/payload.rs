//! One bounded current-statement payload owner; native event/generation checks remain with its caller.
use super::*;
use crate::{prepared_runs::PREPARED_RUN, reads::Flavor};
use culprit_model::sql::lexer::readings_for_grammar;
/// The server ends a statement with dots if it was too long for an event.
const CUT: &str = "...";
/// The text of the statement `e` of the session `t`. Bind the greatest length, and add `joins` to the question.
///
/// What a client prepared has no text in `e` before MySQL 9.7 and on MariaDB. While it runs, the list of sessions has it, on
/// MySQL with the values that the client sent. The server reads that list before the event `e`. So the text belongs to `e`
/// if a look before already had the same event. While a procedure, a function or a trigger runs, the list has the
/// statement inside, which isn't what the client sent.
pub fn columns(flavor: Flavor) -> String {
    // The list has so many bytes of room for a text, and leaves out a last letter of up to four bytes that doesn't fit. A whole
    // text of that length counts as cut too.
    let (listed, room) = match flavor {
        Flavor::Mysql => ("t.PROCESSLIST_INFO", 1_024),
        Flavor::Mariadb => ("p.INFO", 65_535),
    };
    let shortest_cut = room - 3;
    let text = format!(
        "COALESCE(e.SQL_TEXT,CASE WHEN e.EVENT_NAME='{PREPARED_RUN}' AND inside.THREAD_ID IS NULL THEN {listed} END)"
    );
    format!(
        "NULL AS info,CASE WHEN OCTET_LENGTH({text})<=? THEN {text} END AS sql_text,
        OCTET_LENGTH({text}) AS sql_text_bytes,e.SQL_TEXT IS NULL AS is_listed,
        e.SQL_TEXT IS NULL AND OCTET_LENGTH({listed})>={shortest_cut} AS is_cut"
    )
}
/// A statement has at most one other directly inside it that still runs.
const INSIDE: &str = "LEFT JOIN performance_schema.events_statements_current inside
        ON inside.THREAD_ID=t.THREAD_ID AND inside.NESTING_EVENT_LEVEL=1";
pub fn joins(flavor: Flavor) -> String {
    match flavor {
        Flavor::Mysql => INSIDE.into(),
        // It has no other list with the text. Of 1,000 sessions it took the server 1 to 4 ms.
        Flavor::Mariadb => format!("LEFT JOIN information_schema.PROCESSLIST p ON p.ID=t.PROCESSLIST_ID {INSIDE}"),
    }
}
/// The session of a request with its text. Bind the greatest length, the session and its database.
pub fn request_query(flavor: Flavor) -> String {
    selected_request_query(flavor, &columns(flavor), &joins(flavor), 2)
}
/// What the client of each thread sent last, whether that still runs or not. Which statement it is stands beside the text, so
/// nobody takes it for another one. Bind the greatest length, then the threads.
pub fn texts_query(flavor: Flavor, threads: usize) -> Result<String> {
    let binds = vec!["?"; crate::activity::chain_size(threads)?].join(",");
    Ok(format!(
        "SELECT STRAIGHT_JOIN e.THREAD_ID AS thread_id,e.EVENT_ID AS event_id,e.TIMER_START AS timer_start,
        e.MYSQL_ERRNO AS error,e.LOCK_TIME AS lock_time,{}
        FROM performance_schema.threads t
        JOIN performance_schema.events_statements_current e ON e.THREAD_ID=t.THREAD_ID AND e.NESTING_EVENT_LEVEL=0
        {}
        WHERE t.THREAD_ID IN ({binds}) LIMIT {}",
        columns(flavor),
        joins(flavor),
        threads + 1
    ))
}
/// The errors that a statement only gets once the server knows what each of its parts means. With every other one, a value
/// without quotes can stand where a name should, as in `WHERE name = Mary`, and the masking leaves names readable. The
/// session goes on after that, with its locks. So an error that nobody has tried hides the statement.
/// https://dev.mysql.com/doc/mysql-errors/8.4/en/server-error-reference.html
///
/// MySQL 8.4 and 9 and MariaDB 10.11 to 12.3 were asked for each of them, with a second fault in the same statement. A valid
/// statement can also have such a value, as the variable `@mary` or the alias in `SELECT 7, 40 mary`. Nothing tells that one
/// from a name.
const UNDERSTOOD: [u64; 13] = [
    1062, 1451, 1452, 3819, 4025, // A key, a foreign key or a check refused the row.
    1048, 1264, 1364, 1365, 1366, 1406, 1526, // So did a column or a partition.
    3572, // The row has a lock, and the statement says `NOWAIT`.
];
/// The shortest time in picoseconds that a statement waits for a row before it gives up, and a little less than the second that
/// `innodb_lock_wait_timeout` has at least. MySQL counts a wait for a table as none.
const WAITED_FOR_A_ROW: u64 = 900_000_000_000;
/// Whether the server knew what each part of the last statement of a session means. The row has its `MYSQL_ERRNO` as `error` and
/// its `LOCK_TIME` as `lock_time`.
pub fn is_understood(row: &Rec, flavor: Flavor) -> Result<bool> {
    let Some(error) = row.unsigned("error")? else { return Ok(false) };
    let locked = row.unsigned("lock_time")?.unwrap_or_default();
    Ok(match (error, flavor) {
        (0, _) => true,
        // `SIGNAL` in a trigger or a procedure. MariaDB runs a function before it knows the next part: `SET @x = f(), @y = Mary`.
        (1644, Flavor::Mysql) => true,
        // It gave up waiting. Before the server has the table, it knows nothing of its columns.
        (1205, Flavor::Mysql) => locked >= WAITED_FOR_A_ROW,
        // The same, or it was stopped, or it reached `max_statement_time`. MariaDB says 0 until it has the table.
        (1205 | 1317 | 1969, Flavor::Mariadb) => locked > 0,
        _ => UNDERSTOOD.contains(&error),
    })
}
/// The last statement of a session that runs nothing.
pub fn decode_previous(
    row: &Rec,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
    flavor: Flavor,
) -> Result<PreviousRequest> {
    let text = match decode(row, max_bytes, grammar)?.masked {
        DefinitionPayload::Available { .. } if !is_understood(row, flavor)? => {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotUnderstood }
        }
        // It was read, and the server keeps none.
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected } => {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }
        }
        text => text,
    };
    Ok(PreviousRequest::Statement { text })
}
/// What a statement says.
pub struct StatementText {
    pub masked: DefinitionPayload,
    /// As the client sent it, or the beginning of it.
    pub raw: Option<String>,
    pub is_cut: bool,
    /// It comes from the list of sessions, which the server read before the event beside it.
    pub is_listed: bool,
}
pub fn decode(row: &Rec, max_bytes: usize, grammar: &culprit_model::GrammarProfile) -> Result<StatementText> {
    let sql = row.native_text("sql_text")?;
    let source_bytes = row.unsigned("sql_text_bytes")?;
    if sql.as_ref().is_some_and(|text| text.len() > max_bytes)
        || sql.as_ref().zip(source_bytes).is_some_and(|(text, bytes)| text.len() as u64 != bytes)
    {
        return Err(invalid());
    }
    let is_listed = sql.is_some() && row.unsigned("is_listed")? == Some(1);
    let Some(sql) = sql else {
        let reason =
            if source_bytes.is_some() { PayloadUnavailable::Oversized } else { PayloadUnavailable::NotCollected };
        let masked = DefinitionPayload::Unavailable { reason };
        return Ok(StatementText { masked, raw: None, is_cut: false, is_listed });
    };
    let (kept, is_cut) = match sql.strip_suffix(CUT) {
        Some(beginning) if !is_listed => (beginning, true),
        // The list also ends a text at a byte that is no letter, for example in an image that the client sent.
        _ => {
            let breaks_off = || readings_for_grammar(&sql, grammar).is_err();
            let is_cut = row.unsigned("is_cut")? == Some(1);
            (sql.as_str(), is_listed && (is_cut || breaks_off()))
        }
    };
    let mut masked = DefinitionPayload::kept_sql_with_grammar(kept, is_cut, grammar);
    if is_cut && masked.shown_text().is_none_or(|text| text == "…") {
        masked = DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed };
    }
    Ok(StatementText { masked, raw: Some(sql), is_cut, is_listed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::native::activity::test_support::row;

    #[test]
    fn a_text_comes_with_the_statement_it_belongs_to_and_from_no_more_threads_than_a_chain_has() {
        let sql = texts_query(Flavor::Mysql, 3).unwrap();
        for column in ["e.THREAD_ID AS thread_id", "e.EVENT_ID AS event_id", "e.TIMER_START AS timer_start"] {
            assert!(sql.contains(column), "{column} in {sql}");
        }
        assert!(sql.contains("t.THREAD_ID IN (?,?,?) LIMIT 4") && sql.matches('?').count() == 4, "{sql}");
        let most = culprit_protocol::MAX_BLOCKING_PARTICIPANTS as usize;
        assert!(texts_query(Flavor::Mysql, most).is_ok());
        assert!([0, most + 1].iter().all(|threads| texts_query(Flavor::Mysql, *threads).is_err()));
    }

    #[test]
    fn the_last_statement_is_masked_and_a_missing_one_says_why() {
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        let ended = |error: u64, text: Value, bytes: Value, limit| {
            let fields =
                [("sql_text", text), ("sql_text_bytes", bytes), ("error", error.into()), ("lock_time", 0u64.into())];
            let row = row(2, "Sleep", false).with_fields(&fields);
            let PreviousRequest::Statement { text } = decode_previous(&row, limit, grammar, Flavor::Mysql).unwrap()
            else {
                panic!("the server names one statement")
            };
            text
        };
        let read = |text, bytes, limit| ended(0, text, bytes, limit);
        let sql = "UPDATE orders SET note='private' WHERE id=1";
        let bytes = || Value::UInt(sql.len() as u64);
        let DefinitionPayload::Available { text, .. } = read(sql.into(), bytes(), sql.len()) else { panic!("kept") };
        assert!(text.starts_with("UPDATE orders SET note") && !text.contains("private"), "{text}");
        let reason = |payload| match payload {
            DefinitionPayload::Unavailable { reason } => reason,
            DefinitionPayload::Available { .. } => panic!("there is no text"),
        };
        assert_eq!(reason(read(Value::Null, bytes(), sql.len() - 1)), PayloadUnavailable::Oversized);
        assert_eq!(reason(read(Value::Null, Value::Null, 100)), PayloadUnavailable::Missing);
        let broken = "SELECT 1 FROM people WHERE name = 'O'Canary'";
        let failed = ended(1064, broken.into(), Value::UInt(broken.len() as u64), 100);
        assert_eq!(reason(failed), PayloadUnavailable::NotUnderstood, "nobody knows what is a value in it");
        assert!(ended(1062, sql.into(), bytes(), sql.len()).is_available(), "a duplicate was understood");
    }

    #[test]
    fn a_text_of_the_list_of_sessions_is_masked() {
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        let listed = |text: Option<&str>, bytes: usize| {
            let text = text.map_or(Value::Null, Value::from);
            let row = row(1, "Execute", true).with_fields(&[
                ("sql_text", text),
                ("sql_text_bytes", (bytes as u64).into()),
                ("is_listed", 1u64.into()),
                ("is_cut", 0u64.into()),
            ]);
            decode(&row, 64 * 1024, grammar).unwrap()
        };
        let reason = |text: StatementText| match text.masked {
            DefinitionPayload::Unavailable { reason } => (reason, text.raw),
            DefinitionPayload::Available { text, .. } => panic!("shown: {text}"),
        };
        for whole in ["UPDATE t SET a='Canary', b=4711", r"UPDATE t SET a='it\'s Canary', b=4711"] {
            let text = listed(Some(whole), whole.len());
            let DefinitionPayload::Available { text: masked, .. } = &text.masked else { panic!("not shown: {whole}") };
            assert!(masked.starts_with("UPDATE t SET a="), "{masked}");
            assert!(!masked.contains("Canary") && !masked.contains("4711"), "{masked}");
            assert!(text.is_listed && text.raw.as_deref() == Some(whole));
        }
        assert_eq!(reason(listed(None, 70_000)), (PayloadUnavailable::Oversized, None), "no room in the answer");
    }

    /// MySQL keeps 1,024 bytes of a statement, and the ones that a framework writes are often longer.
    #[test]
    fn a_statement_that_the_server_has_cut_shows_its_beginning_without_values() {
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        let read = |sql: &str, is_listed: bool, is_cut: bool| {
            let fields = [
                ("sql_text", sql.into()),
                ("sql_text_bytes", (sql.len() as u64).into()),
                ("is_listed", u64::from(is_listed).into()),
                ("is_cut", u64::from(is_cut).into()),
            ];
            decode(&row(1, "Execute", true).with_fields(&fields), 64 * 1024, grammar).unwrap()
        };
        let long = "UPDATE orders o SET o.note = 'it''s Canary', o.state = 4711 WHERE o.id = 47114711 AND o.customer";
        for (end, shown) in [
            (long.len(), "UPDATE orders o SET o.note = '?', o.state = ? WHERE o.id = ? AND …"),
            (long.len() - 8, "UPDATE orders o SET o.note = '?', o.state = ? WHERE o.id = ? AND …"),
            (long.len() - 20, "UPDATE orders o SET o.note = '?', o.state = ? WHERE o.id = …"),
            (43, "UPDATE orders o SET o.note = …"),
            (33, "UPDATE orders o SET o.note = …"),
        ] {
            let beginning = &long[..end];
            // The event of a statement ends with dots, and the list of sessions just ends.
            for (sql, is_listed) in [(format!("{beginning}..."), false), (beginning.to_owned(), true)] {
                let text = read(&sql, is_listed, is_listed);
                assert_eq!(text.masked.shown_text().as_deref(), Some(shown), "{sql}");
                assert!(text.masked.is_cut() && text.is_cut && text.raw.as_deref() == Some(sql.as_str()));
            }
        }
        // Nothing but the text itself says that it ends at a byte that is no letter.
        let image = read("UPDATE t SET image=_binary'Canary ", true, false);
        assert_eq!(image.masked.shown_text().as_deref(), Some("UPDATE t SET image=…"));
        // An event without the dots is whole. If Culprit can't read such a text, nothing of it is its beginning.
        let strange = read("UPDATE t SET image=_binary'Canary ", false, true);
        assert!(!strange.is_cut && !format!("{:?}", strange.masked).contains("Canary"), "{:?}", strange.masked);
        for nothing_to_show in ["/* Canary", "'Canary"] {
            let hidden = DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed };
            assert_eq!(read(nothing_to_show, true, true).masked, hidden);
        }
    }

    /// Only the first columns tell whether a question may take its text from there, so both products get the same rule.
    #[test]
    fn the_list_of_sessions_is_only_asked_for_what_the_event_does_not_say() {
        for (flavor, list, cut) in [(Flavor::Mysql, "t.PROCESSLIST_INFO", 1_021), (Flavor::Mariadb, "p.INFO", 65_532)] {
            let (columns, joins) = (columns(flavor), joins(flavor));
            let text = format!(
                "COALESCE(e.SQL_TEXT,CASE WHEN e.EVENT_NAME='statement/com/Execute' AND inside.THREAD_ID IS NULL THEN {list} END)"
            );
            assert!(columns.contains(&format!("OCTET_LENGTH({text}) AS sql_text_bytes")), "{columns}");
            assert!(joins.contains("inside.NESTING_EVENT_LEVEL=1"), "{joins}");
            assert!(columns.contains(&format!("OCTET_LENGTH({list})>={cut} AS is_cut")), "{columns}");
            assert_eq!(joins.contains("information_schema.PROCESSLIST"), flavor == Flavor::Mariadb, "{joins}");
            for sql in [texts_query(flavor, 2).unwrap(), request_query(flavor)] {
                let places = [
                    "performance_schema.threads t",
                    "events_statements_current e ",
                    "events_statements_current inside",
                ];
                let places = places.map(|list| sql.find(list).unwrap());
                assert!(places.is_sorted(), "the list comes before the event: {sql}");
            }
            assert!(texts_query(flavor, 2).unwrap().starts_with("SELECT STRAIGHT_JOIN "));
        }
    }

    /// Each of these came from a real server, and in each the part `Canary` stands where a name should.
    #[test]
    fn a_statement_with_a_value_that_looks_like_a_name_is_understood_with_no_error_that_can_come_first() {
        let is_understood = |error: Value, lock_time: u64, flavor| {
            let row = row(2, "Sleep", false).with_fields(&[("error", error), ("lock_time", lock_time.into())]);
            super::is_understood(&row, flavor).unwrap()
        };
        let second = 1_000_000_000_000;
        for (error, sql) in [
            (1064u64, "SELECT 1 FROM people WHERE name = 'O'Canary'"),
            (1149, "SELECT 1 FROM people WHERE name = 'O'Canary'"),
            (1054, "SELECT 1 FROM people WHERE name = Canary"),
            (1109, "SELECT upper(canary.smith)"),
            (1136, "INSERT INTO people (id, name) VALUES (7, Canary, Mary)"),
            (1305, "SELECT 1 FROM people WHERE name = Canary (12)"),
            (1318, "CALL note(Canary, Mary)"),
            (1327, "SELECT 1 FROM people LIMIT Canary"),
            (1370, "SELECT 1 FROM people WHERE name = Canary (Mary)"),
            (1582, "SELECT upper(Canary, Mary)"),
            (1583, "SELECT upper(Canary Mary)"),
            // A second fault, and the server never came to the name.
            (1046, "SELECT a FROM people WHERE name = Canary"),
            (1142, "SELECT a FROM secret WHERE name = Canary"),
            (1143, "SELECT b FROM partly WHERE name = Canary"),
            (1146, "SELECT a FROM nobody WHERE name = Canary"),
            (1052, "SELECT 1 FROM people p, people q WHERE name = Canary"),
            (1093, "UPDATE people SET b = (SELECT a FROM people) ORDER BY Canary LIMIT 1"),
            (1100, "UPDATE people SET name = Canary"),
            (1176, "SELECT a FROM people USE INDEX (nope) WHERE name = Canary"),
            (1213, "SELECT a FROM aaa WHERE name = Canary"),
            (1242, "SET @x = (SELECT b FROM people WHERE a > 1), @y = Canary"),
            (1290, "INSERT INTO people VALUES (9, 1, Canary, NULL)"),
            (1292, "DELETE FROM people WHERE d = 'nonsense' AND name = Canary"),
            (1690, "SELECT a FROM people WHERE 18446744073709551615 + 1 AND Canary"),
            (1792, "INSERT INTO people VALUES (9, 1, Canary, NULL)"),
            (3141, "SELECT a FROM people WHERE JSON_EXTRACT('{', '$.a') AND Canary"),
            (4078, "DELETE FROM people WHERE b = ST_GeomFromText('x') ORDER BY Canary"),
            (65_000, "a statement with an error that nobody has tried"),
        ] {
            for flavor in [Flavor::Mysql, Flavor::Mariadb] {
                assert!(!is_understood(error.into(), 2 * second, flavor), "{error} of {flavor:?}: {sql}");
            }
        }
        for flavor in [Flavor::Mysql, Flavor::Mariadb] {
            for error in UNDERSTOOD.into_iter().chain([0]) {
                assert!(is_understood(error.into(), 0, flavor), "{error} of {flavor:?}");
            }
            assert!(!is_understood(Value::Null, second, flavor), "the server doesn't say how it ended");
        }
        // `SET @x = boom(), @y = Canary`
        let signalled = [Flavor::Mysql, Flavor::Mariadb].map(|flavor| is_understood(1644u64.into(), 0, flavor));
        assert_eq!(signalled, [true, false]);
    }

    /// Whoever gave up waiting for a row can have others, and keeps them.
    #[test]
    fn a_statement_that_gave_up_waiting_is_understood_if_it_waited_for_a_row() {
        let is_understood = |error: u64, picoseconds: u64, flavor| {
            let fields = [("error", error.into()), ("lock_time", picoseconds.into())];
            super::is_understood(&row(2, "Sleep", false).with_fields(&fields), flavor).unwrap()
        };
        let (read_the_dictionary, second) = (9_000_000, 1_000_000_000_000);
        for (picoseconds, understood) in [(0, false), (read_the_dictionary, false), (second, true)] {
            assert_eq!(is_understood(1205, picoseconds, Flavor::Mysql), understood, "{picoseconds}");
        }
        for error in [1205, 1317, 1969] {
            assert!(!is_understood(error, 0, Flavor::Mariadb), "{error}: it waited for the table");
            assert!(is_understood(error, 45_000_000, Flavor::Mariadb), "{error}: it waited for a row, or ran");
        }
    }
}
