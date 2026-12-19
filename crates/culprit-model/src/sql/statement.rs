//! Identify the main statement in captured application SQL.

use crate::dialect::GrammarProfile;

/// Strip client parameter declarations, leading comments and statement separators.
pub fn statement_body(text: &str) -> &str {
    strip_prefixes(text, true, |sql| sql.starts_with("--").then(|| sql.find('\n').unwrap_or(sql.len())))
}

/// Classify captured SQL with its owner's comment markers, terminators and block nesting rules.
pub fn statement_body_for_grammar<'a>(text: &'a str, grammar: &GrammarProfile) -> &'a str {
    strip_prefixes(text, grammar.nested_block_comments, |sql| {
        grammar.line_comment(sql, grammar.span_dash_comment).map(|(_, end)| end)
    })
}

fn strip_prefixes(mut text: &str, nested_comments: bool, line_comment_end: impl Fn(&str) -> Option<usize>) -> &str {
    loop {
        text = text.trim_start();
        let body = without_parameter_list(text);
        if body.len() != text.len() {
            text = body;
        } else if let Some(end) = line_comment_end(text) {
            text = &text[end..];
        } else if text.starts_with("/*") {
            let Ok(end) = super::block_comment_end(text.as_bytes(), 0, nested_comments) else {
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

/// The statement a `WITH` list leads to: `WITH b AS (SELECT …) DELETE FROM jobs …` is a delete, not a read. The text
/// from the first verb outside the common table expressions' parentheses and strings; any other text as it is.
pub fn main_statement(text: &str) -> &str {
    let text = statement_body(text).trim_start_matches(|c: char| c.is_whitespace() || c == '(');
    if !text.get(..4).is_some_and(|w| w.eq_ignore_ascii_case("with")) {
        return text;
    }
    let bytes = text.as_bytes();
    let (mut depth, mut quote, mut i) = (0i32, None::<u8>, 4);
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                b'\'' | b'"' => quote = Some(c),
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ if depth == 0
                    && c.is_ascii_alphabetic()
                    && !bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b'_' =>
                {
                    let word: String =
                        text[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if matches!(
                        word.to_ascii_lowercase().as_str(),
                        "select" | "insert" | "update" | "delete" | "merge" | "values"
                    ) {
                        return &text[i..];
                    }
                    i += word.len();
                    continue;
                }
                _ => {}
            },
        }
        i += 1;
    }
    text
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

    #[test]
    fn statements_after_comments_parameters_and_ctes_keep_their_original_text() {
        let sql = "(@p nvarchar(10)) ; /* outer /* nested */ */ with page as (select 'delete') UPDATE tasks SET done=1";
        assert_eq!(main_statement(sql), "UPDATE tasks SET done=1");
        assert_eq!(main_statement("/* unfinished"), "/* unfinished");
    }
}
