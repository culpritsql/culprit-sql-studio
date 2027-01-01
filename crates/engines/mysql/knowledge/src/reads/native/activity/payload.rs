//! One bounded current-statement payload owner; native event/generation checks remain with its caller.
use super::*;
use crate::reads::Flavor;
pub const COLUMNS: &str = "NULL AS info,CASE WHEN OCTET_LENGTH(e.SQL_TEXT)<=? THEN e.SQL_TEXT ELSE NULL END AS sql_text,OCTET_LENGTH(e.SQL_TEXT) AS sql_text_bytes";
/// What the client of each thread sent last, whether that still runs or not. Which statement it is stands beside the text, so
/// nobody takes it for another one. Bind the greatest length, then the threads.
pub fn texts_query(threads: usize) -> Result<String> {
    let binds = vec!["?"; crate::activity::chain_size(threads)?].join(",");
    Ok(format!(
        "SELECT e.THREAD_ID AS thread_id,e.EVENT_ID AS event_id,e.TIMER_START AS timer_start,
        e.MYSQL_ERRNO AS error,e.LOCK_TIME AS lock_time,{COLUMNS}
        FROM performance_schema.events_statements_current e
        WHERE e.NESTING_EVENT_LEVEL=0 AND e.THREAD_ID IN ({binds}) LIMIT {}",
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
    let (text, _) = decode(row, max_bytes, grammar)?;
    let text = match text {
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
pub fn decode(
    row: &Rec,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<(DefinitionPayload, Option<String>)> {
    let sql = row.native_text("sql_text")?;
    let source_bytes = row.unsigned("sql_text_bytes")?;
    if sql.as_ref().is_some_and(|text| text.len() > max_bytes)
        || sql.as_ref().zip(source_bytes).is_some_and(|(text, bytes)| text.len() as u64 != bytes)
    {
        return Err(invalid());
    }
    let payload = match &sql {
        Some(sql) => DefinitionPayload::sql_with_grammar(sql, grammar),
        None => DefinitionPayload::Unavailable {
            reason: if source_bytes.is_some_and(|bytes| bytes > max_bytes as u64) {
                PayloadUnavailable::Oversized
            } else {
                PayloadUnavailable::NotCollected
            },
        },
    };
    Ok((payload, sql))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::native::activity::test_support::row;

    #[test]
    fn a_text_comes_with_the_statement_it_belongs_to_and_from_no_more_threads_than_a_chain_has() {
        let sql = texts_query(3).unwrap();
        for column in ["e.THREAD_ID AS thread_id", "e.EVENT_ID AS event_id", "e.TIMER_START AS timer_start"] {
            assert!(sql.contains(column), "{column} in {sql}");
        }
        assert!(sql.contains("e.THREAD_ID IN (?,?,?) LIMIT 4") && sql.matches('?').count() == 4, "{sql}");
        let most = culprit_protocol::MAX_BLOCKING_PARTICIPANTS as usize;
        assert!(texts_query(most).is_ok());
        assert!(texts_query(0).is_err() && texts_query(most + 1).is_err());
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
