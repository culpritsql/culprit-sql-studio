//! Identify the main statement in captured application SQL.

use super::{SqlCode, search_code};
use crate::dialect::GrammarProfile;

/// A statement without the parameter declarations, comments and separators in front of it.
pub fn statement_body_for_grammar<'a>(mut text: &'a str, grammar: &GrammarProfile) -> &'a str {
    loop {
        text = text.trim_start();
        let body = without_parameter_list(text);
        if body.len() != text.len() {
            text = body;
        } else if let Some((_, end)) = grammar.line_comment(text, grammar.span_dash_comment) {
            text = &text[end..];
        } else if text.starts_with("/*") {
            let Ok(end) = super::block_comment_end(text.as_bytes(), 0, grammar.nested_block_comments) else {
                return text;
            };
            text = &text[end..];
        } else if let Some(rest) = text.strip_prefix(';') {
            text = rest;
        } else {
            return text;
        }
    }
}

/// A statement from its first word on, behind any comments and parentheses: `(/* app */ (SELECT 1) UNION …`.
pub fn statement_words<'a>(mut text: &'a str, grammar: &GrammarProfile) -> &'a str {
    loop {
        let rest =
            statement_body_for_grammar(text, grammar).trim_start_matches(|c: char| c.is_whitespace() || c == '(');
        if rest.len() == text.len() {
            return rest;
        }
        text = rest;
    }
}

/// The statement a `WITH` list leads to: `WITH b AS (SELECT …) DELETE FROM jobs …` is a delete, not a read. The text
/// from the first verb outside the common table expressions' parentheses, literals and comments; any other text as it is.
pub fn main_statement<'a>(text: &'a str, grammar: &GrammarProfile) -> &'a str {
    let text = statement_words(text, grammar);
    if !text.get(..4).is_some_and(|w| w.eq_ignore_ascii_case("with")) {
        return text;
    }
    search_code(text, grammar, SqlCode::behind_with).map_or(text, |at| &text[at..])
}

/// Skip the balanced parameter declarations captured in front of a statement.
pub fn without_parameter_list(text: &str) -> &str {
    let text = text.trim_start();
    let Some(inside) = text.strip_prefix('(').filter(|rest| rest.trim_start().starts_with('@')) else {
        return text;
    };
    let mut depth = 1;
    for (at, c) in inside.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 1 => return &inside[at + 1..],
            ')' => depth -= 1,
            _ => {}
        }
    }
    text
}

/// Leading ASCII keyword after common SQL comments and opening parentheses.
/// A cursor or plan hint only. Admission requires the full statement scanner.
pub fn leading_keyword(text: &str) -> Option<String> {
    let mut rest = text.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(after) = rest.strip_prefix('(') {
            rest = after.trim_start();
        } else {
            break;
        }
    }
    let word: String = rest.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    (!word.is_empty()).then(|| word.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::main_statement;
    use crate::{GrammarProfile, advice_sql::tests::test_grammar};

    #[test]
    fn statements_after_comments_parameters_and_ctes_keep_their_original_text() {
        let grammar = GrammarProfile { nested_block_comments: true, ..test_grammar(&[]) };
        let sql = "(@p nvarchar(10)) ; /* outer /* nested */ */ with page as (select 'delete') UPDATE tasks SET done=1";
        assert_eq!(main_statement(sql, &grammar), "UPDATE tasks SET done=1");
        assert_eq!(main_statement("/* unfinished", &grammar), "/* unfinished");
        // A quote in a comment opens no literal, and a parenthesis in a literal closes no list.
        let sql = "WITH a AS (SELECT 1 /* it's */) SELECT ') update alice' FROM tasks";
        assert_eq!(main_statement(sql, &grammar), "SELECT ') update alice' FROM tasks");
    }
}
