//! Of a statement that is too long to be masked as a whole, a person sees the beginning. The cut can be anywhere, so each
//! engine's own ways to write a value and a name are cut at every letter here.

use super::fixture_engine;
use crate::{builtin_roster, engine_ids};
use culprit_model::{
    EngineId, GrammarProfile,
    plan::DefinitionPayload,
    request_code::RequestCode,
    sql::{
        MAX_REDACT_BEGINNING_BYTES, MAX_REDACT_PAREN_DEPTH, RedactedStatement, redact_long_sql, redact_sql_beginning,
        redact_sql_for_grammar,
    },
};

/// Not in the rest of the statement.
const SECRET: &str = "ZQXJK0123456789éß漢😀Ω\u{fffd}";

/// Only the first `kept` bytes of the piece are in the beginning. The brackets make the statement too long, because that
/// takes much less time than so many words.
fn cut_after(kept: usize, piece: &str, grammar: &GrammarProfile) -> RedactedStatement {
    let (lead, rest) = ("SELECT /*", "*/ * FROM t WHERE c = ");
    let comment = "-".repeat(MAX_REDACT_BEGINNING_BYTES - lead.len() - rest.len() - kept);
    let brackets = "(".repeat(MAX_REDACT_PAREN_DEPTH + 1);
    redact_long_sql(&format!("{lead}{comment}{rest}{piece} AND d IN {brackets}"), grammar, &|_| false)
}

/// From the last letter before the piece to the first one after it.
fn cut_at_every_letter(engine: &EngineId, piece: &str, check: impl Fn(&str)) {
    let roster = builtin_roster();
    let grammar = fixture_engine(&roster, engine).grammar();
    for kept in 0..=piece.len() + 1 {
        let shown = cut_after(kept, piece, grammar);
        let cut = format!("{engine:?}, {kept} of {piece:?}: {}", shown.text);
        // What a session can read in two ways ends the text before the brackets, so nothing was cut.
        assert!(shown.is_cut || shown.text.ends_with("WHERE c = …"), "{cut}");
        assert!(shown.text.starts_with("SELECT /* … */ * FROM t WHERE c"), "{cut}");
        check(&shown.text);
    }
}

const UUID: &str = "a50e8400-e29b-41d4-a716-446655440000";
const HASH: &str = "c0ffee0123456789c0ffee01";

/// How a session of any engine can write a value.
const VALUES: &[&str] = &[
    "'ZQX JK'",
    "'ZQX, JK'",
    "'ZQX'' JK'",
    "'ZQX'''",
    "'ZQX\" JK'",
    "'ZQX /* JK'",
    "'ZQX */ JK'",
    "'ZQX -- JK'",
    "'ZQX\nJK'",
    "'ZQX [JK], {\"Q\": 1}'",
    "'ZQX, ...'",
    "'é ß漢, 😀Ω'",
    "73550912.25",
    "1.5",
    "-.5e-3",
    "0x5A51584A4B",
    UUID,
    HASH,
    "/* ZQX JK */ 1",
    "/* it's ZQX 1 */ 1",
    "-- ZQX JK\n 1",
    "-- it's \"ZQX\n 1",
];

/// How only the sessions of this engine can write one. A backslash before a quote ends a text or doesn't, as the session
/// says.
const OWN_VALUES: [(EngineId, &[&str]); 6] = [
    (
        engine_ids::MSSQL,
        &["N'ZQX JK'", "N'ZQX'' JK'", r"N'ZQX\ JK'", r"'ZQX\'", r#""ZQX JK""#, r#""it's ZQX""#, "/* Z /* Q */ X */ 1"],
    ),
    (
        engine_ids::MYSQL,
        &[
            r"'ZQX\\ JK'",
            r"'ZQX\' JK'",
            r"'ZQX\'",
            r#""ZQX JK""#,
            r#""ZQX"" JK""#,
            r#""ZQX\" JK""#,
            "N'ZQX JK'",
            "_binary'ZQX JK'",
            "x'5A51'",
            "# ZQX JK\n 1",
        ],
    ),
    (
        engine_ids::POSTGRES,
        &[
            "$tag$ZQX JK$tag$",
            "$$ZQX JK$$",
            "$tag$ZQX $$ JK$tag$",
            "$$it's ZQX$$",
            r"E'ZQX\\ JK'",
            r"E'ZQX\' JK'",
            "E'ZQX'' JK'",
            r"'ZQX\' JK'",
            r"'ZQX\'",
            "U&'ZQX JK'",
            "B'101'",
            "/* Z /* Q */ X */ 1",
        ],
    ),
    (
        engine_ids::YUGABYTE,
        &[
            "$tag$ZQX JK$tag$",
            "$$ZQX JK$$",
            "$$it's ZQX$$",
            r"E'ZQX\\ JK'",
            r"E'ZQX\' JK'",
            r"'ZQX\' JK'",
            r"'ZQX\'",
            "U&'ZQX JK'",
            "/* Z /* Q */ X */ 1",
        ],
    ),
    (
        engine_ids::CLICKHOUSE,
        &[
            r"'ZQX\\ JK'",
            r"'ZQX\' JK'",
            "$$ZQX JK$$",
            "$tag$ZQX $$ JK$tag$",
            "‘ZQX JK’",
            "['ZQX', 'JK']",
            "# ZQX JK\n 1",
            "// ZQX JK\n 1",
            "/* Z /* Q */ X */ 1",
        ],
    ),
    (engine_ids::SQLITE, &["x'5A51584A4B'", r"'ZQX\'", r#""ZQX JK""#]),
];

fn shows_no_value(shown: &str, sent: &str) {
    assert!(!shown.contains(|letter| SECRET.contains(letter)), "{shown}\n    of {sent}");
}

#[test]
fn no_part_of_a_value_that_is_cut_is_shown() {
    for (engine, own) in &OWN_VALUES {
        for piece in VALUES.iter().chain(*own) {
            cut_at_every_letter(engine, piece, |shown| shows_no_value(shown, piece));
        }
    }
}

/// A server keeps only so many bytes of a statement. Some write three dots behind them, and a letter of several bytes can
/// be cut too.
#[test]
fn a_statement_that_a_server_has_cut_at_any_byte_shows_no_part_of_a_value() {
    let roster = builtin_roster();
    for (engine, own) in &OWN_VALUES {
        let grammar = fixture_engine(&roster, engine).grammar();
        for value in VALUES.iter().chain(*own) {
            for (one, other) in [(*value, "'ZQX JK'"), ("/* it's ZQX */ 1", *value), (*value, *value)] {
                let sql = format!("UPDATE t SET a = {one}, b = {other} WHERE c IN ({one},{other})");
                for end in 0..=sql.len() {
                    let letters = &sql[..sql.floor_char_boundary(end)];
                    let half = if letters.len() < end { "\u{fffd}" } else { "" };
                    for dots in ["", "..."] {
                        let text = format!("{letters}{half}{dots}");
                        let shown = redact_sql_beginning(&text, grammar);
                        shows_no_value(&shown, &text);
                        assert!(letters.len() < 13 || shown.starts_with("UPDATE t SET"), "{shown}\n    of {text}");
                        // Whoever takes it for a whole statement shows none either. Only a key that no quotes are around
                        // looks like a name then, and no statement has one.
                        if ![UUID, HASH].contains(value) {
                            shows_no_value(&redact_sql_for_grammar(&text, grammar), &text);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_name_that_is_cut_is_shown_whole_or_not_at_all() {
    let own: [(EngineId, &[&str]); 6] = [
        (engine_ids::MSSQL, &["[ZQX JK]", "[ZQX]] JK]", r#""ZQX JK""#]),
        (engine_ids::MYSQL, &["`ZQX JK`", "`ZQX`` JK`"]),
        (engine_ids::POSTGRES, &[r#""ZQX JK""#, r#""ZQX"" JK""#]),
        (engine_ids::YUGABYTE, &[r#""ZQX JK""#, r#""ZQX"" JK""#]),
        (engine_ids::CLICKHOUSE, &["`ZQX JK`", r#""ZQX JK""#]),
        (engine_ids::SQLITE, &["[ZQX JK]", "`ZQX JK`", r#""ZQX JK""#]),
    ];
    for (engine, own) in &own {
        for name in ["ZQXJK", "ZQ.XJ.K"].iter().chain(*own) {
            cut_at_every_letter(engine, name, |shown| {
                let is_absent = !shown.contains(|letter| SECRET.contains(letter));
                assert!(is_absent || shown.contains(name), "{engine:?} {name:?}: {shown}");
            });
        }
    }
}

/// In MySQL a backslash can stand for itself or for the next letter, as its session says. Then nothing behind it is shown,
/// so there is nothing to cut.
#[test]
fn a_string_that_can_be_read_in_two_ways_ends_what_is_shown() {
    let roster = builtin_roster();
    let grammar = fixture_engine(&roster, &engine_ids::MYSQL).grammar();
    let piece = r"'ZQX\' JK'";
    for kept in 0..=piece.len() + 1 {
        let shown = cut_after(kept, piece, grammar);
        assert_eq!(shown.text, "SELECT /* … */ * FROM t WHERE c = …", "{kept}");
    }
}

#[test]
fn a_list_of_33_000_values_still_shows_what_the_statement_does() {
    let values = |last: u32| (0..33_000).chain([last]).map(|value| value.to_string()).collect::<Vec<_>>().join(", ");
    let long = |last| format!("DELETE FROM orders WHERE id IN ({}) AND state = 'open'", values(last));
    for engine in builtin_roster().engines() {
        let grammar = engine.grammar();
        let sql = DefinitionPayload::sql_with_grammar(&long(1), grammar);
        assert!(sql.is_cut() && sql.whole_text().is_none() && sql.is_valid(), "{engine:?}");
        let shown = sql.shown_text().unwrap();
        assert!(shown.starts_with("DELETE FROM orders WHERE id IN (?, ?, ?") && shown.ends_with('…'), "{engine:?}");
        assert!(shown.len() < MAX_REDACT_BEGINNING_BYTES && !shown.contains("state"), "{engine:?}");
        assert_eq!(sql.clone_redacted_for_grammar(grammar), sql, "masked again, it is still only a beginning");
        assert_eq!(redact_sql_for_grammar(&long(1), grammar), "…", "a plain text can't say that it is cut");

        // The two differ only behind the cut, and nobody may take one for the other.
        let batch = |last| RequestCode::sent(DefinitionPayload::sql_with_grammar(&long(last), grammar)).unwrap();
        assert!(!batch(1).is_identified() && !batch(2).is_identified());
    }
}
