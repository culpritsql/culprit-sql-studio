//! Of a statement that is too long to be masked as a whole, a person sees the beginning. The cut can be anywhere, so each
//! engine's own ways to write a value and a name are cut at every letter here.

use super::fixture_engine;
use crate::{builtin_roster, engine_ids};
use culprit_model::{
    EngineId, GrammarProfile,
    plan::DefinitionPayload,
    request_code::RequestCode,
    sql::{
        MAX_REDACT_BEGINNING_BYTES, MAX_REDACT_PAREN_DEPTH, RedactedStatement, redact_long_sql, redact_sql_for_grammar,
    },
};

/// Not in the rest of the statement.
const SECRET: &str = "ZQXJK0123456789";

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
        assert!(shown.is_cut && shown.text.starts_with("SELECT /* … */ * FROM t WHERE c"), "{cut}");
        check(&shown.text);
    }
}

const UUID: &str = "a50e8400-e29b-41d4-a716-446655440000";
const HASH: &str = "c0ffee0123456789c0ffee01";

#[test]
fn no_part_of_a_value_that_is_cut_is_shown() {
    let everywhere =
        ["'ZQX JK'", "'ZQX'' JK'", "'ZQX, JK'", "73550912.25", UUID, HASH, "/* ZQX JK */ 1", "-- ZQX JK\n 1"];
    let own: [(EngineId, &[&str]); 6] = [
        (engine_ids::MSSQL, &["N'ZQX JK'", "N'ZQX'' JK'", "0x5A51584A4B", "N'ZQX\\ JK'"]),
        (engine_ids::MYSQL, &[r"'ZQX\\ JK'", r#""ZQX JK""#, r#""ZQX"" JK""#, "_binary'ZQX JK'", "# ZQX JK\n 1"]),
        (
            engine_ids::POSTGRES,
            &["$tag$ZQX JK$tag$", "$$ZQX JK$$", "$tag$ZQX $$ JK$tag$", r"E'ZQX\\ JK'", "E'ZQX'' JK'", "U&'ZQX JK'"],
        ),
        (engine_ids::YUGABYTE, &["$tag$ZQX JK$tag$", "$$ZQX JK$$", r"E'ZQX\\ JK'", "U&'ZQX JK'"]),
        (engine_ids::CLICKHOUSE, &[r"'ZQX\\ JK'", "$$ZQX JK$$"]),
        (engine_ids::SQLITE, &["x'5A51584A4B'"]),
    ];
    for (engine, own) in &own {
        for piece in everywhere.iter().chain(*own) {
            cut_at_every_letter(engine, piece, |shown| {
                assert!(!shown.contains(|letter| SECRET.contains(letter)), "{engine:?} {piece:?}: {shown}");
            });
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
