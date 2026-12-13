//! Failing-first redaction policy v2 corpus (rounds 38 & 39) and deterministic property tests.

use culprit_model::EngineId;
use culprit_model::dialect::grammar::GrammarProfile;
use culprit_model::sql::{MAX_REDACT_INPUT_BYTES, MAX_REDACT_PAREN_DEPTH, MAX_REDACT_TOKENS};
use culprit_model::sql::{
    ProseSource, RedactLimit, redact_expression_checked, redact_expression_for_grammar, redact_prose_checked,
    redact_prose_for_grammar, redact_sql_checked, redact_sql_for_grammar,
};

mod n1;
mod n2;
mod p2;
mod p3;
mod p4;
mod p5;
mod s2;
mod s3;
mod s4;
mod s5;
mod s6;
mod s7;
mod s8;
mod s9;
mod sources;

pub(super) fn all_engines() -> [EngineId; 6] {
    [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::SQLITE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ]
}

pub(super) fn grammar_of(engine: &EngineId) -> &'static GrammarProfile {
    let roster = culprit_portable_roster::builtin_roster();
    roster.require(engine).expect("built-in engine").grammar()
}

pub(super) fn assert_sql_clean(engine: &EngineId, input: &str, forbidden: &[&str]) -> String {
    let grammar = grammar_of(engine);
    let once = redact_sql_for_grammar(input, grammar);
    let twice = redact_sql_for_grammar(&once, grammar);
    assert_eq!(once, twice, "{engine:?} statement redaction not idempotent for {input:?} -> {once:?}");
    for needle in forbidden {
        assert!(!once.contains(needle), "{engine:?} statement leaked {needle:?} in {once:?} (from {input:?})");
    }
    once
}

pub(super) fn assert_expr_clean(engine: &EngineId, input: &str, forbidden: &[&str]) -> String {
    let grammar = grammar_of(engine);
    let once = redact_expression_for_grammar(input, grammar);
    let twice = redact_expression_for_grammar(&once, grammar);
    assert_eq!(once, twice, "{engine:?} expression redaction not idempotent for {input:?} -> {once:?}");
    for needle in forbidden {
        assert!(!once.contains(needle), "{engine:?} expression leaked {needle:?} in {once:?} (from {input:?})");
    }
    once
}

pub(super) fn assert_prose_clean(engine: &EngineId, source: ProseSource, input: &str, forbidden: &[&str]) -> String {
    let grammar = grammar_of(engine);
    let once = redact_prose_for_grammar(input, grammar, source);
    let twice = redact_prose_for_grammar(&once, grammar, source);
    assert_eq!(once, twice, "{engine:?}/{source:?} prose redaction not idempotent for {input:?} -> {once:?}");
    for needle in forbidden {
        assert!(!once.contains(needle), "{engine:?}/{source:?} prose leaked {needle:?} in {once:?} (from {input:?})");
    }
    once
}

struct Rng(u64);

impl Rng {
    const fn seeded(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % items.len();
        &items[idx]
    }
}

#[test]
fn property_statement_redactor_hides_canaries_is_idempotent_and_enforces_limits() {
    let canary = "CANARY_STMT_987654321";
    let hex_canary = "deadbeef0123456789abcdef";
    let uuid_canary = "550e8400-e29b-41d4-a716-446655440000";
    let mut rng = Rng::seeded(0x5EED_57A7_E001);
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        let value_slots: Vec<String> = vec![
            format!("'{canary}'"),
            format!("N'{canary}'"),
            format!("E'{canary}'"),
            format!("_utf8mb4'{canary}'"),
            format!("DATE'{canary}'"),
            format!("$${canary}$$"),
            format!("$tag${canary}$tag$"),
            format!("\u{2018}{canary}\u{2019}"),
            "987654321".into(),
            format!("0x{hex_canary}"),
            hex_canary.into(),
            uuid_canary.into(),
            format!("/* {canary} */"),
            format!("/*+ INDEX({canary}) */"),
            format!("-- {canary}\n"),
            format!("/*+ MAX_EXECUTION_TIME({canary}) */"),
            format!("OPTION (FAST 987654321, USE HINT('{canary}'))"),
        ];
        let mut statement_forms: Vec<String> = vec![
            format!("SET app.secret = {canary}"),
            format!("SET @u := {canary}"),
            format!("PRAGMA key = {canary}"),
            format!("COPY users FROM STDIN\n{canary}\n\\."),
            format!("SELECT * FROM {canary}_srv.{canary}_db.dbo.orders WHERE a = "),
            format!("SELECT * FROM {canary}_db.public.orders WHERE a = "),
            format!("{canary}_unknown_lead arg1, arg2"),
            format!("GRANT SELECT ON {canary}_db.dbo.orders TO {canary}_user"),
            format!("SELECT * FROM remote('{canary}_cluster', '{canary}_db', 'orders')"),
            format!("SELECT * FROM OPENQUERY('{canary}_srv', 'SELECT 1')"),
            format!("SELECT * FROM dblink('{canary}_srv', 'SELECT 1')"),
        ];
        if engine == culprit_portable_roster::engine_ids::CLICKHOUSE {
            statement_forms.push(format!("SELECT * FROM remote({canary}_cluster, {canary}_db, orders)"));
        } else if engine == culprit_portable_roster::engine_ids::MSSQL {
            statement_forms.push(format!("SELECT * FROM OPENQUERY({canary}_srv, 'SELECT 1')"));
        } else if engine == culprit_portable_roster::engine_ids::POSTGRES
            || engine == culprit_portable_roster::engine_ids::YUGABYTE
        {
            statement_forms.push(format!("SELECT * FROM dblink({canary}_srv, 'SELECT 1')"));
        }
        for _ in 0..120 {
            let mut sql = String::from("SELECT id FROM orders WHERE ");
            let clauses = (rng.next_u64() % 4) + 1;
            for c in 0..clauses {
                if c > 0 {
                    sql.push_str(" AND ");
                }
                sql.push_str("col = ");
                sql.push_str(rng.pick(&value_slots));
            }
            if rng.next_u64().is_multiple_of(3) {
                sql.push_str("; ");
                sql.push_str(rng.pick(&statement_forms));
            }
            let out = assert_sql_clean(&engine, &sql, &[canary, "987654321", "deadbeef", "550e8400"]);
            assert!(redact_sql_checked(&sql, grammar).is_ok());
            assert_eq!(redact_sql_checked(&out, grammar).unwrap(), out);
        }

        // Typed limits with zero partial output.
        let oversize = format!("SELECT '{}'", "a".repeat(MAX_REDACT_INPUT_BYTES));
        assert_eq!(redact_sql_checked(&oversize, grammar), Err(RedactLimit::InputTooLarge));
        assert_eq!(redact_sql_for_grammar(&oversize, grammar), "…");

        let deep =
            format!("SELECT {}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1), ")".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(redact_sql_checked(&deep, grammar), Err(RedactLimit::NestingTooDeep));
        assert_eq!(redact_sql_for_grammar(&deep, grammar), "…");

        let many = format!("SELECT {}1", "a+".repeat(MAX_REDACT_TOKENS + 1));
        assert_eq!(redact_sql_checked(&many, grammar), Err(RedactLimit::TooManyTokens));
        assert_eq!(redact_sql_for_grammar(&many, grammar), "…");
    }
}

#[test]
fn property_expression_redactor_hides_canaries_is_idempotent_and_enforces_limits() {
    let canary = "CANARY_EXPR_987654321";
    let mut rng = Rng::seeded(0x5EED_E494_0002);
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        let mut fragments: Vec<String> = vec![
            format!("status = '{canary}'"),
            format!("name = N'{canary}'"),
            format!("body = $${canary}$$"),
            format!("title = \u{2018}{canary}\u{2019}"),
            "amount > 987654321".into(),
            "raw = 0xDEADBEEF12345678".into(),
            "uid = 550e8400-e29b-41d4-a716-446655440000".into(),
            format!("/* {canary} */ a = 1"),
            format!("/*+ INDEX({canary}) */ b = 2"),
            format!("EXISTS (SELECT 1 FROM srv_{canary}.db_{canary}.dbo.orders)"),
            format!("srv_{canary}.db_{canary}.dbo.orders.id = 1"),
            format!("db_{canary}.dbo.orders.id = 1"),
            format!("EXISTS (SELECT 1 FROM t WHERE tok = '{canary}')"),
            format!("x = 1; SET app.k = {canary}"),
            format!("OPENQUERY('{canary}_srv', 'SELECT 1')"),
            format!("remote('{canary}_cl', '{canary}_db', 't')"),
            format!("dblink('{canary}_srv', 'SELECT 1')"),
        ];
        if engine == culprit_portable_roster::engine_ids::MSSQL {
            fragments.push(format!("OPENQUERY({canary}_srv, 'SELECT 1')"));
        } else if engine == culprit_portable_roster::engine_ids::CLICKHOUSE {
            fragments.push(format!("remote({canary}_cl, {canary}_db, t)"));
        } else if engine == culprit_portable_roster::engine_ids::POSTGRES
            || engine == culprit_portable_roster::engine_ids::YUGABYTE
        {
            fragments.push(format!("dblink({canary}_srv, 'SELECT 1')"));
        }
        for _ in 0..120 {
            let mut expr = String::new();
            let count = (rng.next_u64() % 3) + 1;
            for i in 0..count {
                if i > 0 {
                    expr.push_str(" AND ");
                }
                expr.push_str(rng.pick(&fragments));
            }
            let out = assert_expr_clean(&engine, &expr, &[canary, "987654321", "DEADBEEF", "550e8400"]);
            assert!(redact_expression_checked(&expr, grammar).is_ok());
            assert_eq!(redact_expression_checked(&out, grammar).unwrap(), out);
        }

        let oversize = "a".repeat(MAX_REDACT_INPUT_BYTES + 1);
        assert_eq!(redact_expression_checked(&oversize, grammar), Err(RedactLimit::InputTooLarge));
        assert_eq!(redact_expression_for_grammar(&oversize, grammar), "…");

        let deep = format!("{}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1), ")".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(redact_expression_checked(&deep, grammar), Err(RedactLimit::NestingTooDeep));
        assert_eq!(redact_expression_for_grammar(&deep, grammar), "…");

        let many = format!("{}1", "a+".repeat(MAX_REDACT_TOKENS + 1));
        assert_eq!(redact_expression_checked(&many, grammar), Err(RedactLimit::TooManyTokens));
        assert_eq!(redact_expression_for_grammar(&many, grammar), "…");
    }
}

#[test]
fn property_prose_redactor_hides_canaries_is_idempotent_and_enforces_limits() {
    let canary = "CANARY_PROSE_987654321";
    let spans: Vec<String> = vec![
        format!("'{canary}'"),
        format!("\"{canary}\""),
        format!("`{canary}`"),
        format!("``{canary}``"),
        format!("[{canary}]"),
        format!("\u{2018}{canary}\u{2019}"),
        format!("\u{201c}{canary}\u{201d}"),
        format!("$${canary}$$"),
        format!("$tag${canary}$tag$"),
        format!("TEXT'{canary}'"),
        format!("N'{canary}'"),
        format!("_utf8mb4'{canary}'"),
        "10.20.30.40".into(),
        "2001:db8:85a3:0:0:8a2e:370:7334".into(),
        "550e8400-e29b-41d4-a716-446655440000".into(),
        "0xDEADBEEF".into(),
        "123-45-6789".into(),
        "$49,120.00".into(),
        "987654321".into(),
    ];
    let mut rng = Rng::seeded(0x5EED_9405_0003);
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        for source in [ProseSource::Product, ProseSource::User, ProseSource::Engine] {
            for _ in 0..80 {
                let mut prose = String::from("Observed ");
                let count = (rng.next_u64() % 4) + 1;
                for i in 0..count {
                    if i > 0 {
                        prose.push_str(" and ");
                    }
                    prose.push_str(rng.pick(&spans));
                }
                prose.push_str(" on table.");
                let out = assert_prose_clean(
                    &engine,
                    source,
                    &prose,
                    &[canary, "987654321", "10.20.30.40", "2001:db8", "550e8400", "DEADBEEF", "123-45-6789", "49,120"],
                );
                assert!(redact_prose_checked(&prose, grammar, source).is_ok());
                assert_eq!(redact_prose_checked(&out, grammar, source).unwrap(), out);
            }

            let oversize = "a".repeat(MAX_REDACT_INPUT_BYTES + 1);
            assert_eq!(redact_prose_checked(&oversize, grammar, source), Err(RedactLimit::InputTooLarge));
            assert_eq!(redact_prose_for_grammar(&oversize, grammar, source), "…");
        }
    }
}

#[test]
fn property_multibyte_utf8_never_panics_across_all_entry_points_and_engines() {
    // R42a-C1 exact reviewer inputs + systematic multibyte insertion at every char boundary.
    let templates = [
        "SELECT aaaaaä(1)",
        r#"SELECT "aaaaaä"(1)"#,
        "SELECT dblin(1) FROM orders",
        "SELECT iceber(1) FROM orders",
        "SELECT a.b.c FROM orders WHERE x = 'val' /* note */",
        "SELECT $tag$secret$tag$ FROM orders",
        "SELECT secret_db...* FROM orders",
        "don't touch 'value' or `code` or [item] or $tag$body$tag$",
    ];
    let multibyte = ["ä", "€", "😀"];

    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        for exact in ["SELECT aaaaaä(1)", r#"SELECT "aaaaaä"(1)"#] {
            let out = assert_sql_clean(&engine, exact, &["1"]);
            assert_eq!(redact_sql_checked(&out, grammar).unwrap(), out);
            let e_out = assert_expr_clean(&engine, exact, &["1"]);
            assert_eq!(redact_expression_checked(&e_out, grammar).unwrap(), e_out);
        }
        for template in templates {
            let boundaries: Vec<usize> =
                template.char_indices().map(|(idx, _)| idx).chain(std::iter::once(template.len())).collect();
            for &pos in &boundaries {
                for &mb in &multibyte {
                    let mut mutated = String::with_capacity(template.len() + mb.len());
                    mutated.push_str(&template[..pos]);
                    mutated.push_str(mb);
                    mutated.push_str(&template[pos..]);

                    let sql_once = redact_sql_for_grammar(&mutated, grammar);
                    let sql_twice = redact_sql_for_grammar(&sql_once, grammar);
                    assert_eq!(sql_once, sql_twice, "{engine:?} sql UTF-8 idempotence for {mutated:?}");

                    let expr_once = redact_expression_for_grammar(&mutated, grammar);
                    let expr_twice = redact_expression_for_grammar(&expr_once, grammar);
                    assert_eq!(expr_once, expr_twice, "{engine:?} expr UTF-8 idempotence for {mutated:?}");

                    for source in [ProseSource::Product, ProseSource::User, ProseSource::Engine] {
                        let prose_once = redact_prose_for_grammar(&mutated, grammar, source);
                        let prose_twice = redact_prose_for_grammar(&prose_once, grammar, source);
                        assert_eq!(
                            prose_once, prose_twice,
                            "{engine:?}/{source:?} prose UTF-8 idempotence for {mutated:?}"
                        );
                    }
                }
            }
        }
    }
}
