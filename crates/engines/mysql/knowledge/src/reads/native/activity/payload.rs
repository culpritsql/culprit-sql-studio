//! One bounded current-statement payload owner; native event/generation checks remain with its caller.
use super::*;
pub const COLUMNS: &str = "NULL AS info,CASE WHEN OCTET_LENGTH(e.SQL_TEXT)<=? THEN e.SQL_TEXT ELSE NULL END AS sql_text,OCTET_LENGTH(e.SQL_TEXT) AS sql_text_bytes";
/// What the client of each thread sent last, whether that still runs or not. Which statement it is stands beside the text, so
/// nobody takes it for another one. Bind the greatest length, then the threads.
pub fn texts_query(threads: usize) -> Result<String> {
    let binds = vec!["?"; crate::activity::chain_size(threads)?].join(",");
    Ok(format!(
        "SELECT e.THREAD_ID AS thread_id,e.EVENT_ID AS event_id,e.TIMER_START AS timer_start,{COLUMNS}
        FROM performance_schema.events_statements_current e
        WHERE e.NESTING_EVENT_LEVEL=0 AND e.THREAD_ID IN ({binds}) LIMIT {}",
        threads + 1
    ))
}
/// The last statement of a session that runs nothing.
pub fn decode_previous(
    row: &Rec,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<PreviousRequest> {
    let (text, _) = decode(row, max_bytes, grammar)?;
    let text = match text {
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
        let read = |text: Value, bytes: Value, limit| {
            let row = row(2, "Sleep", false).with_fields(&[("sql_text", text), ("sql_text_bytes", bytes)]);
            let PreviousRequest::Statement { text } = decode_previous(&row, limit, grammar).unwrap() else {
                panic!("the server names one statement")
            };
            text
        };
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
    }
}
