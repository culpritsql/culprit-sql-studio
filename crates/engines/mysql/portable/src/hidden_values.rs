//! No part of a value stays in a statement, wherever the server cut its text and whatever the session's `sql_mode` was.
use culprit_model::{plan::DefinitionPayload, sql::redact_sql_for_grammar};
use std::collections::BTreeSet;

/// Only the values below have these letters, so one of them alone is already a part of a value.
const LETTERS: [char; 12] = ['Q', 'X', 'Z', 'J', '7', '9', 'é', 'ß', '漢', '😀', 'Ω', '\u{fffd}'];

/// How a session can write a value, or a comment that holds one.
const IN_EVERY_MODE: &[&str] = &[
    "'QXZJ'",
    "'QX ZJ, 79'",
    "'QX''ZJ'",
    "'QX'''",
    "'QX\"ZJ'",
    "'QX\"ZJ', \"id\", 'J\"Q'",
    "'QX`ZJ'",
    "'QX -- ZJ'",
    "'QX # ZJ'",
    "'QX /* ZJ'",
    "'QX */ ZJ'",
    "'QX; ZJ'",
    "'QX\nZJ'",
    "'QX...'",
    "'QX' 'ZJ'",
    "'é ß漢, 😀Ω'",
    "_utf8mb4'QX ZJ'",
    "_utf8mb4 'QXé'",
    "_binary'QX\u{fffd} ZJ'",
    "N'QX ZJ'",
    "n'QX'",
    "x'7979'",
    "0x7979",
    "b'1' + 79",
    "7979",
    "-79.97",
    ".797",
    "79.",
    "79e7",
    "7.9e-97",
    "'7979-09-07'",
    "DATE'7979-09-07'",
    "TIMESTAMP '7979-09-07 09:07:09.79'",
    "1 /* QX ZJ 79 */",
    "1 /* it's QX */",
    "1 /*! + 'QX ZJ' */",
    "1 /*!80000 + 79 */",
    "1 /*+ QX(ZJ) */",
    "1 -- QX ZJ 79\n",
    "1 -- it's \"QX\n",
    "1 # QX ZJ\n",
];
const WITH_BACKSLASHES: &[&str] =
    &[r"'QX\'ZJ'", r"'QX\\'", r"'QX\\\' ZJ'", r"'\'QX'", r"'QX\nZJ\0'", r"_utf8mb4'QX\' ZJ'"];
/// With `NO_BACKSLASH_ESCAPES`. Most of these mean something else to a session without it.
const WITH_PLAIN_BACKSLASHES: &[&str] = &[r"'QX\'", r"'C:\QX\', 'ZJ'", r"'\'", r"'QX\''ZJ'", r"'QX\\'"];
/// Without `ANSI_QUOTES`.
const IN_DOUBLE_QUOTES: &[&str] =
    &["\"QX ZJ\"", "\"QX\"\"ZJ\"", "\"QX'ZJ\"", "\"QX'ZJ\", 'id', \"J'Q\"", "\"QX\" 'ZJ'", "\"é漢 😀\""];
const IN_DOUBLE_QUOTES_WITH_BACKSLASHES: &[&str] = &["\"QX\\\"ZJ\"", "\"QX\\\\\"", "\"QX\\\" ZJ'\""];

/// The values that one session can send, for each `sql_mode` that changes how the server reads them.
fn sessions() -> [Vec<&'static str>; 4] {
    [
        [WITH_BACKSLASHES, IN_DOUBLE_QUOTES, IN_DOUBLE_QUOTES_WITH_BACKSLASHES],
        [WITH_PLAIN_BACKSLASHES, IN_DOUBLE_QUOTES, &["\"QX\\\", \"ZJ\""]],
        [WITH_BACKSLASHES, &["`id`"], &["\"id\""]],
        [WITH_PLAIN_BACKSLASHES, &["`id`"], &["\"id\""]],
    ]
    .map(|own| [IN_EVERY_MODE].into_iter().chain(own).flatten().copied().collect())
}

fn statement(one: &str, other: &str) -> String {
    format!("UPDATE t SET a={one}, b={other} WHERE c IN ({one},2)")
}

fn assert_no_value(shown: &str, sent: &str) {
    assert!(!shown.contains(LETTERS), "{shown}\n    of {sent}");
}

#[test]
fn a_whole_statement_shows_no_part_of_a_value() {
    for values in sessions() {
        for (one, other) in values.iter().flat_map(|one| values.iter().map(move |other| (one, other))) {
            let sql = statement(one, other);
            let shown = redact_sql_for_grammar(&sql, &crate::profile::GRAMMAR);
            assert_no_value(&shown, &sql);
            assert!(shown.starts_with("UPDATE t SET a="), "{shown}\n    of {sql}");
        }
    }
}

/// The server counts bytes, so a letter of several bytes can be cut too. Whoever reads it gets a mark for it or nothing.
#[test]
fn a_statement_that_is_cut_at_any_byte_shows_no_part_of_a_value() {
    let mut beginnings = BTreeSet::new();
    for values in sessions() {
        // Beside a plain text, a comment with a quote, and whatever only this session can send.
        for beside in ["'QX ZJ'", "1 /* it's QX */", values[values.len() - 1]] {
            for sql in values.iter().flat_map(|value| [statement(value, beside), statement(beside, value)]) {
                for end in 0..=sql.len() {
                    let letters = sql.floor_char_boundary(end);
                    beginnings.insert(sql[..letters].to_owned());
                    if letters < end {
                        beginnings.insert(format!("{}\u{fffd}", &sql[..letters]));
                    }
                }
            }
        }
    }
    for beginning in &beginnings {
        let kept = DefinitionPayload::kept_sql_with_grammar(beginning, true, &crate::profile::GRAMMAR);
        let DefinitionPayload::Available { text, is_cut: true, .. } = &kept else { panic!("{kept:?}") };
        assert_no_value(text, beginning);
        assert!(beginning.len() < 13 || text.starts_with("UPDATE t SET"), "{text}\n    of {beginning}");
        // Whoever takes it for a whole statement shows none either.
        assert_no_value(&redact_sql_for_grammar(beginning, &crate::profile::GRAMMAR), beginning);
    }
}
