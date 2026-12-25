//! One bounded current-statement payload owner; native event/generation checks remain with its caller.
use super::*;
pub const COLUMNS: &str = "NULL AS info,CASE WHEN OCTET_LENGTH(e.SQL_TEXT)<=? THEN e.SQL_TEXT ELSE NULL END AS sql_text,OCTET_LENGTH(e.SQL_TEXT) AS sql_text_bytes";
/// What a session runs now. A sleeping or completed one still has its last statement in the same place.
const CURRENT_SQL: &str =
    "CASE WHEN e.END_EVENT_ID IS NULL AND t.PROCESSLIST_COMMAND<>'Sleep' THEN e.SQL_TEXT ELSE NULL END";
const PREVIOUS_SQL: &str = "CASE WHEN t.PROCESSLIST_COMMAND='Sleep' THEN e.SQL_TEXT ELSE NULL END";

/// The current text of each participant, or the last one of an idle session. Bind the greatest length twice.
pub fn participant_columns() -> String {
    format!(
        "NULL AS info,{},{}",
        bounded_columns(CURRENT_SQL, "sql_text"),
        bounded_columns(PREVIOUS_SQL, "previous_text")
    )
}
fn bounded_columns(sql: &str, name: &str) -> String {
    format!("CASE WHEN OCTET_LENGTH({sql})<=? THEN {sql} ELSE NULL END AS {name},OCTET_LENGTH({sql}) AS {name}_bytes")
}
pub fn decode(
    row: &Rec,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<(DefinitionPayload, Option<String>)> {
    decode_text(row, "sql_text", max_bytes, grammar)
}
/// The last statement of a session that runs nothing.
pub fn decode_previous(
    row: &Rec,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<PreviousRequest> {
    let (text, _) = decode_text(row, "previous_text", max_bytes, grammar)?;
    let text = match text {
        // It was read, and the server keeps none.
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected } => {
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }
        }
        text => text,
    };
    Ok(PreviousRequest::Statement { text })
}
fn decode_text(
    row: &Rec,
    name: &str,
    max_bytes: usize,
    grammar: &culprit_model::GrammarProfile,
) -> Result<(DefinitionPayload, Option<String>)> {
    let sql = row.native_text(name)?;
    let source_bytes = row.unsigned(&format!("{name}_bytes"))?;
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
    fn a_running_and_an_idle_session_never_lend_each_other_their_text() {
        assert_eq!(format!("NULL AS info,{}", bounded_columns("e.SQL_TEXT", "sql_text")), COLUMNS);
        let columns = participant_columns();
        assert_eq!(columns.matches(CURRENT_SQL).count(), 3);
        assert_eq!(columns.matches(PREVIOUS_SQL).count(), 3);
        assert_eq!(columns.matches('?').count(), 2);
        assert!(CURRENT_SQL.contains("e.END_EVENT_ID IS NULL AND t.PROCESSLIST_COMMAND<>'Sleep'"));
        assert!(PREVIOUS_SQL.contains("t.PROCESSLIST_COMMAND='Sleep'"));
    }

    #[test]
    fn the_last_statement_is_masked_and_a_missing_one_says_why() {
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        let read = |text: Value, bytes: Value, limit| {
            let row = row(2, "Sleep", false).with_fields(&[("previous_text", text), ("previous_text_bytes", bytes)]);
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
