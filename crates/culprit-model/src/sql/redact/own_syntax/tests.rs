use super::super::{MAX_REDACT_TOKENS, RedactLimit};
use super::super::{redact_scanned_sql, redact_sql_checked, redact_sql_for_grammar, tests::dual_mode_grammar};
use crate::dialect::{GrammarProfile, OwnSyntax, ReadSyntax, SyntaxPart, SyntaxToken};

/// `RUN name value value`, where the first literal is a statement, the second a declaration, and `!` is no part of it.
/// `WITHIN 5 seconds` is a clause, and the engine knows everything between its two words up to a mark.
struct Run;

impl OwnSyntax for Run {
    fn declares_parameters(&self, text: &str) -> bool {
        text == "@id int"
    }

    fn procedure_call<'a>(
        &self,
        tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>,
        first_in_batch: bool,
    ) -> Option<ReadSyntax> {
        let led = match tokens.next()? {
            SyntaxToken::Word("RUN") => true,
            SyntaxToken::Quoted(_) if first_in_batch => false,
            _ => return None,
        };
        let mut texts = [SyntaxPart::Statement, SyntaxPart::Declaration].into_iter();
        let mut parts = vec![SyntaxPart::Shown];
        let mut complete = true;
        for (at, token) in tokens.enumerate() {
            parts.push(match token {
                SyntaxToken::Mark("!") => {
                    complete = false;
                    break;
                }
                SyntaxToken::Literal(_) => texts.next().unwrap_or(SyntaxPart::Value),
                _ if at == 0 && led => SyntaxPart::Shown,
                SyntaxToken::Mark(_) => SyntaxPart::Shown,
                _ => SyntaxPart::Value,
            });
        }
        Some(ReadSyntax { parts, complete })
    }

    fn clause<'a>(&self, tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>) -> Option<ReadSyntax> {
        if tokens.next() != Some(SyntaxToken::Word("WITHIN")) {
            return None;
        }
        let mut parts = vec![SyntaxPart::Shown];
        for token in tokens {
            match token {
                SyntaxToken::Mark(_) => break,
                SyntaxToken::Word("seconds") => {
                    parts.push(SyntaxPart::Shown);
                    return Some(ReadSyntax { parts, complete: true });
                }
                _ => parts.push(SyntaxPart::Known),
            }
        }
        Some(ReadSyntax { parts, complete: false })
    }
}

fn grammar() -> GrammarProfile {
    GrammarProfile {
        own_syntax: Some(&Run),
        redact_batch_terminator: Some("DONE"),
        redact_parameter_markers: &["?", "@name"],
        ..dual_mode_grammar()
    }
}

fn assert_shown(cases: &[(&str, &str)]) {
    for (sql, expected) in cases {
        let shown = redact_sql_for_grammar(sql, &grammar());
        assert_eq!(shown, *expected, "{sql}");
        assert_eq!(redact_sql_for_grammar(&shown, &grammar()), shown, "{sql}");
    }
}

#[test]
fn a_call_is_shown_as_the_engine_reads_it() {
    assert_shown(&[
        (r#"RUN "Close Day" 5, late, "Ada""#, r#"RUN "Close Day" ?, ?, '?'"#),
        ("RUN /* Ada */ close 5; RUN open -7", "RUN /* … */ close ?; RUN open -?"),
        ("RUN close 5 ! Ada; RUN open 6", "RUN close ? …; RUN open ?"),
        // A number and a literal stay hidden, also where the engine takes them for a name.
        ("RUN 5", "RUN ?"),
        ("RUN close 'x", "RUN close …"),
        ("(@P1 int)RUN close @P1", "(@P1 int)RUN close ?"),
        ("walk", "…"),
    ]);
}

/// Only what the engine knows is shown with its number, and only where the clause stands.
#[test]
fn a_clause_is_shown_as_the_engine_reads_it() {
    assert_shown(&[
        ("SELECT 7 FROM t WITHIN 5 seconds", "SELECT ? FROM t WITHIN 5 seconds"),
        ("SELECT 7 FROM t WITHIN 'short' seconds; SELECT 8", "SELECT ? FROM t WITHIN 'short' seconds; SELECT ?"),
        (
            "SELECT a FROM t WITHIN /* Ada */ 5 seconds WHERE a = 8",
            "SELECT a FROM t WITHIN /* … */ 5 seconds WHERE a = ?",
        ),
        ("SELECT a FROM t WITHIN 5 ! 'Ada', 8; SELECT 9", "SELECT a FROM t WITHIN 5 …; SELECT ?"),
        ("SELECT a FROM t WITHIN 5", "SELECT a FROM t WITHIN 5 …"),
        ("SELECT t.WITHIN, 5 seconds FROM t", "SELECT t.WITHIN, ? seconds FROM t"),
        ("SELECT (WITHIN 5 seconds) FROM t", "SELECT (WITHIN ? seconds) FROM t"),
    ]);
}

#[test]
fn only_the_first_statement_of_a_batch_can_begin_without_a_word_for_it() {
    assert_shown(&[
        (
            r#"-- Ada
"close" 5; "close" 6"#,
            "-- …\n\"close\" ?; …",
        ),
        ("RUN close 5\nDONE\n\"open\" 6", "RUN close ?\nDONE\n\"open\" ?"),
        ("SELECT 1\nDONE\n\"open\" 6", "SELECT ?\nDONE\n\"open\" ?"),
        ("SET x\nDONE\n\"open\" 6", "SET …\nDONE\n\"open\" ?"),
        ("RUN close ! 5\nDONE\n\"open\" 6", "RUN close …\nDONE\n\"open\" ?"),
        ("; \"close\" 5", "; …"),
    ]);
}

#[test]
fn only_a_statement_and_a_declaration_are_opened() {
    assert_shown(&[
        (
            "RUN text 'SELECT a FROM t WHERE b = ''x''', '@id int', '@id int'",
            "RUN text 'SELECT a FROM t WHERE b = ''?''', '@id int', '?'",
        ),
        ("RUN text 'SELECT 1', 'ada int'", "RUN text 'SELECT ?', '?'"),
        ("RUN text 'RUN text ''SELECT 1'''", "RUN text 'RUN text ''?'''"),
        // A backslash can stand for something else in one of the two modes.
        (r"RUN text 'SELECT a\nFROM t'", "RUN text '?'"),
    ]);
}

/// The scan lists the names of tables. A value that happens to be one of them is still a value.
#[test]
fn a_value_that_is_the_name_of_a_table_stays_hidden() {
    let shown = redact_scanned_sql(r#"RUN close "orders", orders"#, &grammar(), &|name| name == "orders");
    assert_eq!(shown, "RUN close '?', ?");
}

#[test]
fn a_call_with_too_many_tokens_is_refused_like_any_other_statement() {
    let sql = format!("RUN close {}1", "1,".repeat(MAX_REDACT_TOKENS));
    assert_eq!(redact_sql_checked(&sql, &grammar()), Err(RedactLimit::TooManyTokens));
}
