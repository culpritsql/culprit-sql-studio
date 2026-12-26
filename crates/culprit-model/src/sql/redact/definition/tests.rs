use super::super::{redact_sql_for_grammar, tests::dual_mode_grammar};
use crate::dialect::GrammarProfile;

fn assert_shown(cases: &[(&str, &str)]) {
    let grammar = GrammarProfile {
        redact_definition_kinds: &["ROUTINE", "TRIGGER", "REALM"],
        redact_ddl_modifiers: &["OR REPLACE", "OWNED BY =", "SAFE"],
        redact_known_non_template_leads: &[&["CREATE"], &["ALTER"], &["DROP"]],
        ..dual_mode_grammar()
    };
    for (sql, expected) in cases {
        let shown = redact_sql_for_grammar(sql, &grammar);
        assert_eq!(shown, *expected, "{sql}");
        assert_eq!(redact_sql_for_grammar(&shown, &grammar), shown, "{sql}");
    }
}

#[test]
fn a_definition_shows_its_kind_and_its_name_and_hides_its_body() {
    assert_shown(&[
        ("CREATE ROUTINE close(day = 'secret') AS SELECT 7", "CREATE ROUTINE close …"),
        (r#"create or replace routine a."b c".d as 'secret'"#, r#"create or replace routine a."b c".d …"#),
        ("ALTER ROUTINE a . close\nAS 7; SELECT 7", "ALTER ROUTINE a . close …; SELECT ?"),
        ("CREATE ROUTINE IF NOT EXISTS a.close AS 7", "CREATE ROUTINE IF NOT EXISTS a.close …"),
        ("ALTER ROUTINE IF EXISTS close AS 7", "ALTER ROUTINE IF EXISTS close …"),
        ("DROP ROUTINE IF EXISTS a.close, a.open", "DROP ROUTINE IF EXISTS a.close, a.open"),
        // Without a name there is nothing more to show.
        ("CREATE ROUTINE 'secret' AS 7", "CREATE ROUTINE …"),
        ("CREATE ROUTINE a. 7", "CREATE ROUTINE …"),
        ("CREATE SECRET close AS 7", "CREATE …"),
    ]);
}

#[test]
fn a_definition_that_is_only_a_name_hides_nothing_and_has_no_mark() {
    assert_shown(&[
        ("CREATE REALM shop", "CREATE REALM shop"),
        (r#"create realm if not exists "a shop" ;"#, r#"create realm if not exists "a shop";"#),
        ("ALTER REALM shop; CREATE REALM other; SELECT 7", "ALTER REALM shop; CREATE REALM other; SELECT ?"),
        ("CREATE REALM shop\nLIMIT 7; CREATE REALM other", "CREATE REALM shop …; CREATE REALM other"),
        ("CREATE REALM ada@home SECRET hunter2", "CREATE REALM ada …"),
        ("CREATE REALM 'ada'@'home' SECRET 'hunter2'", "CREATE REALM …"),
        ("CREATE REALM shop 'hunt", "CREATE REALM shop …"),
        ("DROP REALM IF EXISTS shop, 'secret'", "DROP REALM IF EXISTS shop, '?'"),
        ("CREATE REALM", "CREATE REALM"),
    ]);
}

#[test]
fn a_trigger_shows_its_table() {
    assert_shown(&[
        ("CREATE TRIGGER t ON a.orders AS 7", "CREATE TRIGGER t ON a.orders …"),
        (
            r#"CREATE TRIGGER t AFTER INSERT OR UPDATE OF total, "a note" ON orders WHEN 'secret'"#,
            r#"CREATE TRIGGER t AFTER INSERT OR UPDATE OF total, "a note" ON orders …"#,
        ),
        ("CREATE TRIGGER t AS 7 ON orders", "CREATE TRIGGER t …"),
        ("CREATE ROUTINE t ON orders", "CREATE ROUTINE t …"),
    ]);
}

#[test]
fn the_value_of_a_modifier_is_hidden() {
    assert_shown(&[
        ("CREATE OWNED BY = ada-l@'%' ROUTINE a.close AS 7", "CREATE OWNED BY = … ROUTINE a.close …"),
        ("CREATE OWNED BY = ada SAFE VIEW v AS SELECT 7", "CREATE OWNED BY = … SAFE VIEW v AS SELECT ?"),
        ("CREATE OWNED BY = ada; ROUTINE a.close", "CREATE …; …"),
        ("CREATE OWNED BY = ada", "CREATE …"),
        ("CREATE OWNED BY = ROUTINE a.close", "CREATE …"),
        // Another kind of object can have a routine in its body.
        ("CREATE OWNED BY = ada@b JOB j DO CREATE ROUTINE a.close", "CREATE …"),
        ("CREATE OWNED BY = ada JOB j DO DROP VIEW v", "CREATE …"),
    ]);
}
