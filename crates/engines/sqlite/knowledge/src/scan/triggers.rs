//! SQLite declares one event in a trigger header. Its body can contain unrelated writes and ON clauses.
use culprit_model::{
    dialect::{
        DoubleQuote,
        maintenance::{name_end, word},
    },
    sql::lexer::{Token, lex_for_grammar},
};
use culprit_sqlite_portable::GRAMMAR;

pub(super) fn event(definition: &str) -> Option<&'static str> {
    // At the name positions in a CREATE TRIGGER header, double quotes delimit an identifier.
    let mode = GRAMMAR.modes.iter().find(|mode| mode.double_quote == DoubleQuote::Identifier)?;
    let tokens = lex_for_grammar(definition, &GRAMMAR, *mode).ok()?;
    let mut at = after_trigger_name(&tokens)?;
    if word(&tokens, at, "before") || word(&tokens, at, "after") {
        at += 1;
    } else if word(&tokens, at, "instead") && word(&tokens, at + 1, "of") {
        at += 2;
    }
    let code = if word(&tokens, at, "insert") {
        "I"
    } else if word(&tokens, at, "delete") {
        "D"
    } else if word(&tokens, at, "update") {
        "U"
    } else {
        return None;
    };
    at += 1;
    if code == "U" && word(&tokens, at, "of") {
        at = name_end(&tokens, at + 1)?;
        while tokens.get(at) == Some(&Token::Punct(',')) {
            at = name_end(&tokens, at + 1)?;
        }
    }
    (word(&tokens, at, "on") && name_end(&tokens, at + 1).is_some()).then_some(code)
}

fn after_trigger_name(tokens: &[Token<'_>]) -> Option<usize> {
    if !word(tokens, 0, "create") {
        return None;
    }
    let mut at = 1;
    if word(tokens, at, "temp") || word(tokens, at, "temporary") {
        at += 1;
    }
    if !word(tokens, at, "trigger") {
        return None;
    }
    at += 1;
    if word(tokens, at, "if") && word(tokens, at + 1, "not") && word(tokens, at + 2, "exists") {
        at += 3;
    }
    name_end(tokens, at)
}

#[cfg(test)]
mod tests {
    use super::event;

    #[test]
    fn only_the_header_selects_the_event() {
        for (definition, expected) in [
            (
                "CREATE TRIGGER t AFTER UPDATE ON orders BEGIN INSERT INTO audit_log VALUES (NEW.id) ON CONFLICT(id) DO NOTHING; END",
                Some("U"),
            ),
            (
                "CREATE TRIGGER t BEFORE DELETE ON items BEGIN INSERT INTO log SELECT a.id FROM a JOIN b ON a.id=b.id; END",
                Some("D"),
            ),
            (
                r#"CREATE TEMP TRIGGER IF NOT EXISTS main."before insert" /* DELETE ON */ UPDATE OF "on", [insert] ON orders BEGIN SELECT 1; END"#,
                Some("U"),
            ),
            ("CREATE TRIGGER [update] INSTEAD OF INSERT ON v BEGIN DELETE FROM items; END", Some("I")),
            ("CREATE TRIGGER t -- INSERT ON orders\n DELETE ON orders BEGIN SELECT 1; END", Some("D")),
            ("CREATE TRIGGER bad AFTER UPDATE OF ON orders BEGIN INSERT INTO log VALUES (1); END", None),
            ("CREATE TRIGGER bad AFTER ON orders BEGIN DELETE FROM log; END", None),
            ("CREATE TRIGGER bad UPDATE", None),
        ] {
            assert_eq!(event(definition), expected, "{definition}");
        }
    }
}
