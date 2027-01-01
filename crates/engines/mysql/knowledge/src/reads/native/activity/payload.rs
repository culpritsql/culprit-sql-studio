//! One bounded current-statement payload owner; native event/generation checks remain with its caller.
use super::*;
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
/// The errors of a statement of which the server didn't know what each part means. A value can stand where a name should
/// then, and the masking leaves names readable. The session goes on after that, with its locks.
/// https://dev.mysql.com/doc/mysql-errors/8.4/en/server-error-reference.html
///
/// These are all that MySQL 8.4 and 9.7 and MariaDB 10.11 to 12.3 gave for some 40 values without quotes in 19 places of a
/// statement, and 1149, a syntax error too. A valid statement can also have such a value, as the variable `@mary` or the
/// alias in `SELECT 7, 40 mary`. Nothing tells that one from a name.
const NOT_UNDERSTOOD: [u64; 11] = [
    1064, 1149, // The syntax, as after the second apostrophe of `'O'Brien'`.
    1054, 1109, 1327, // There is no such column, table or variable: `Mary`, `mary.smith`, `LIMIT Mary`.
    1305, 1370, // There is no such function, or the login may not use it: `Smith (Mary)`.
    1136, 1318, 1582, 1583, // Too many values, or a wrong one: `Smith, Mary`.
];
/// Whether the server knew what each part of the last statement of a session means. The row has its `MYSQL_ERRNO` as
/// `error`.
pub fn is_understood(row: &Rec) -> Result<bool> {
    Ok(!row.unsigned("error")?.is_some_and(|error| NOT_UNDERSTOOD.contains(&error)))
}
/// The last statement of a session that runs nothing.
pub fn decode_previous(
    row: &Rec,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<PreviousRequest> {
    let (text, _) = decode(row, max_bytes, grammar)?;
    let text = match text {
        DefinitionPayload::Available { .. } if !is_understood(row)? => {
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
            let fields = [("sql_text", text), ("sql_text_bytes", bytes), ("error", error.into())];
            let row = row(2, "Sleep", false).with_fields(&fields);
            let PreviousRequest::Statement { text } = decode_previous(&row, limit, grammar).unwrap() else {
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
        for (error, sql) in [
            (1064, broken),
            (1149, broken),
            (1054, "SELECT 1 FROM people WHERE name = Canary"),
            (1109, "SELECT upper(canary.smith)"),
            (1136, "INSERT INTO people (id, name) VALUES (7, Canary, Mary)"),
            (1305, "SELECT 1 FROM people WHERE name = Canary (12)"),
            (1318, "CALL note(Canary, Mary)"),
            (1327, "SELECT 1 FROM people LIMIT Canary"),
            (1370, "SELECT 1 FROM people WHERE name = Canary (Mary)"),
            (1582, "SELECT upper(Canary, Mary)"),
            (1583, "SELECT upper(Canary Mary)"),
        ] {
            let failed = ended(error, sql.into(), Value::UInt(sql.len() as u64), 100);
            assert_eq!(reason(failed), PayloadUnavailable::NotUnderstood, "nobody knows what is a value in {sql}");
        }
        for error in [1062, 1146] {
            assert!(ended(error, sql.into(), bytes(), sql.len()).is_available(), "{error}: it was understood");
        }
    }
}
