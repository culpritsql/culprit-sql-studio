//! Earlier hours are compared by the digests of their texts, so a text may only get another one together with new rules.
use culprit_checks::query_family::recorded::{TEXT_RULES, text_digest};
use culprit_model::plan::DefinitionPayload;
use serde::Deserialize;
use std::collections::BTreeMap;

const STATEMENTS: [&str; 14] = [
    "SELECT id, total FROM orders WHERE state = 'open' AND total > 12.50 ORDER BY id",
    "select  id\n\tfrom orders -- the open ones\nwhere state in ('open', 'held', 'new')",
    "/* api:7 */ SELECT id FROM orders WHERE paid = TRUE AND note IS NULL LIMIT 10 OFFSET 20",
    "UPDATE orders SET total = total * 1.19, note = 'it''s done' WHERE id = 42",
    "INSERT INTO days (day, state) VALUES ('2030-05-06', 1), ('2030-05-07', 2)",
    "DELETE FROM days WHERE day < DATE '2030-05-06' AND id = -7",
    "SELECT \"Order\".id FROM \"Order\" WHERE \"Order\".code = 0xFF AND size = 1e6",
    "SELECT [id] FROM [Order Lines] WHERE [code] = N'x' AND id = @id",
    "SELECT `id` FROM `order lines` WHERE `code` = \"x\" AND id = ?",
    "SELECT id FROM orders WHERE id = $1 AND code = $$text$$ AND note = E'a\\'b'",
    "WITH recent AS (SELECT id FROM orders WHERE day > :day) SELECT count(*) FROM recent",
    "EXEC app.close_day @day = '2030-05-06', @force = 1",
    "CALL app.close_day('2030-05-06', 1)",
    "ALTER PROCEDURE app.close_day AS SELECT 1",
];

#[derive(Deserialize, Debug, PartialEq)]
struct Digests {
    redaction: u32,
    comparison: u32,
    /// Of all statements together.
    by_engine: BTreeMap<String, String>,
}

#[test]
fn a_text_keeps_its_digest_until_the_text_rules_change() {
    let of = |engine: culprit_model::Engine| {
        let digests = STATEMENTS.map(|raw| match DefinitionPayload::sql_with_grammar(raw, engine.grammar()) {
            DefinitionPayload::Available { text, .. } => text_digest(&text),
            DefinitionPayload::Unavailable { reason } => format!("{reason:?}"),
        });
        text_digest(&digests.join(" "))
    };
    let roster = culprit_portable_roster::builtin_roster();
    let found = Digests {
        redaction: TEXT_RULES.redaction,
        comparison: TEXT_RULES.comparison,
        by_engine: roster.engines().map(|engine| (engine.id().to_string(), of(engine))).collect(),
    };
    let saved: Digests = serde_json::from_str(include_str!("text_rules.json")).unwrap();
    assert_eq!(
        found, saved,
        "A text has another digest than in the hours that are saved. Raise its version in TEXT_RULES, so that they are \
         compared by their hash alone, and then write the new digests to text_rules.json."
    );
}
