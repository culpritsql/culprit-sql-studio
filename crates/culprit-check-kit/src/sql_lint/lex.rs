//! Statement splitting, tokenization, and grammar-driven lexical helpers for DDL linting,
//! built on [`culprit_model::sql`] lexical primitives with explicit input bounds.

use culprit_model::dialect::{DashCommentRule, GrammarProfile};
use culprit_model::sql::block_comment_end;
use culprit_model::sql::lexer::{
    dollar_quote_end, dollar_quoted_end, escape_string_end, opaque_identifier_spans, skip_quoted_bytes,
};

use super::{MAX_LINT_SQL_BYTES, MAX_LINT_STATEMENTS, MAX_LINT_TOKENS_PER_STATEMENT, SqlLintRefusal};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenizeError {
    InputTooLarge { bytes: usize, max_bytes: usize },
    TooManyTokens { max_tokens: usize },
    OpaqueIdentifier,
}

pub fn compact_sql(stmt: &str) -> String {
    stmt.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn contains_identifier(sql_text: &str, ident: &str, grammar: &GrammarProfile) -> bool {
    try_contains_identifier(sql_text, ident, grammar).unwrap_or(false)
}

pub fn try_contains_identifier(
    sql_text: &str,
    ident: &str,
    grammar: &GrammarProfile,
) -> std::result::Result<bool, SqlLintRefusal> {
    if sql_text.len() > MAX_LINT_SQL_BYTES {
        return Err(SqlLintRefusal::InputTooLarge { bytes: sql_text.len(), max_bytes: MAX_LINT_SQL_BYTES });
    }
    if ident.len() > MAX_LINT_SQL_BYTES {
        return Err(SqlLintRefusal::InputTooLarge { bytes: ident.len(), max_bytes: MAX_LINT_SQL_BYTES });
    }
    let lower_ident = ident.to_ascii_lowercase();
    if lower_ident.is_empty() {
        return Ok(false);
    }
    let lower_sql = sql_text.to_ascii_lowercase();
    if !lower_sql.contains(&lower_ident) {
        return Ok(false);
    }
    let Ok(opaque) = opaque_identifier_spans(sql_text, grammar) else { return Ok(false) };
    let mut opaque_idx = 0usize;
    let is_word = |ch: Option<char>| ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    for (at, matched) in lower_sql.match_indices(&lower_ident) {
        while opaque_idx < opaque.len() && opaque[opaque_idx].end <= at {
            opaque_idx += 1;
        }
        let overlaps_opaque =
            opaque.get(opaque_idx).is_some_and(|span| at < span.end && at + matched.len() > span.start);
        if overlaps_opaque {
            continue;
        }
        let before = lower_sql[..at].chars().last();
        let rest = &lower_sql[at + lower_ident.len()..];
        let after = rest.chars().next();
        if !is_word(before) && !is_word(after) {
            // `db.schema.table` uses the name as a qualifier. A dropped column is the name itself.
            let qualifier = rest.trim_start();
            if qualifier.starts_with('.') || qualifier.starts_with("].[") {
                continue;
            }
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn split_statements(sql: &str, grammar: &GrammarProfile) -> Vec<String> {
    split_statement_spans(sql, grammar).into_iter().map(|span| span.statement).collect()
}

/// An opaque `$$...$$` routine body following an `AS` keyword when the ordinary read grammar disables dollar quotes.
fn opaque_routine_body_end(text: &str, start: usize) -> Option<usize> {
    let sql = &text[start..];
    if !sql.starts_with("$$") {
        return None;
    }
    let before = text[..start].trim_end();
    let word_start = before.rfind(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').map_or(0, |idx| idx + 1);
    if !before[word_start..].eq_ignore_ascii_case("AS") {
        return None;
    }
    Some(dollar_quoted_end(sql.as_bytes(), 0, b"$$").unwrap_or(sql.len()))
}

/// Quoting beyond the ASCII name and string delimiters handled by the grammar's quote flags.
fn extended_token_end(text: &str, start: usize, grammar: &GrammarProfile) -> Option<usize> {
    let sql = &text[start..];
    let first = sql.as_bytes()[0];
    if grammar.e_prefixed_string_escapes
        && matches!(first, b'e' | b'E')
        && sql.as_bytes().get(1) == Some(&b'\'')
        && text[..start].chars().next_back().is_none_or(|ch| !ch.is_alphanumeric() && !matches!(ch, '_' | '$'))
    {
        return Some(escape_string_end(sql, 1, grammar).unwrap_or(sql.len()));
    }
    if first == b'$' {
        if let Some(len) = grammar.parenthesized_parameter_end(sql.as_bytes()) {
            return Some(len);
        }
        return dollar_quote_end(grammar, sql)
            .unwrap_or(Some(sql.len()))
            .or_else(|| grammar.as_dollar_routine_bodies.then(|| opaque_routine_body_end(text, start)).flatten());
    }
    if first >= 0x80 {
        return grammar.unicode_quote(sql).map(|(_, len, _)| len);
    }
    grammar.parenthesized_parameter_end(sql.as_bytes())
}

fn single_quote_escapes(grammar: &GrammarProfile, before_quote: &str) -> bool {
    if !grammar.e_prefixed_string_escapes {
        return grammar.default_string_backslash_escapes;
    }
    let mut preceding = before_quote.chars().rev();
    matches!(preceding.next(), Some('E' | 'e'))
        && preceding.next().is_none_or(|ch| !ch.is_alphanumeric() && !matches!(ch, '_' | '$'))
}

fn line_comment_len(sql: &str, grammar: &GrammarProfile) -> Option<usize> {
    grammar.line_comment(sql, DashCommentRule::Always).map(|(_, len)| len)
}

/// End byte index after a grammar-admitted delimited string or identifier opening at `start`.
fn quoted_token_end(text: &str, start: usize, grammar: &GrammarProfile) -> Option<usize> {
    let bytes = text.as_bytes();
    match bytes[start] {
        b'\'' => {
            let escapes = single_quote_escapes(grammar, &text[..start]);
            Some(skip_quoted_bytes(bytes, start, b'\'', escapes))
        }
        b'"' => Some(skip_quoted_bytes(bytes, start, b'"', grammar.double_quoted_identifier_backslash_escapes)),
        b'`' if grammar.accept_backtick_identifiers => {
            Some(skip_quoted_bytes(bytes, start, b'`', grammar.backtick_identifier_backslash_escapes))
        }
        b'[' if grammar.accept_bracket_identifiers => Some(skip_quoted_bytes(bytes, start, b']', false)),
        _ => None,
    }
}

pub struct StatementSpan {
    pub start: usize,
    pub end: usize,
    pub statement: String,
    /// The enclosing source segment includes trivia omitted from the diagnostic span.
    pub segment_start: usize,
    pub segment_end: usize,
}

pub fn split_statement_spans(sql: &str, grammar: &GrammarProfile) -> Vec<StatementSpan> {
    try_split_statement_spans(sql, grammar).unwrap_or_default()
}

pub fn try_split_statement_spans(
    sql: &str,
    grammar: &GrammarProfile,
) -> std::result::Result<Vec<StatementSpan>, SqlLintRefusal> {
    if sql.len() > MAX_LINT_SQL_BYTES {
        return Err(SqlLintRefusal::InputTooLarge { bytes: sql.len(), max_bytes: MAX_LINT_SQL_BYTES });
    }
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut current = String::new();
    let mut stmt_start: Option<usize> = None;
    let mut stmt_end: usize = 0;
    let mut segment_start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = extended_token_end(sql, i, grammar) {
            stmt_start.get_or_insert(i);
            stmt_end = i + len;
            current.push_str(&sql[i..stmt_end]);
            i = stmt_end;
            continue;
        }
        if let Some(len) = line_comment_len(&sql[i..], grammar) {
            i += len;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = block_comment_end(bytes, i, grammar.nested_block_comments).unwrap_or(bytes.len());
            current.push(' ');
            continue;
        }
        if let Some(end) = quoted_token_end(sql, i, grammar) {
            stmt_start.get_or_insert(i);
            stmt_end = end;
            current.push_str(&sql[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b';' {
            let trimmed = current.trim();
            if !trimmed.is_empty()
                && let Some(start) = stmt_start.take()
            {
                if out.len() >= MAX_LINT_STATEMENTS {
                    return Err(SqlLintRefusal::TooManyStatements { max_statements: MAX_LINT_STATEMENTS });
                }
                out.push(StatementSpan {
                    start,
                    end: i + 1,
                    statement: trimmed.into(),
                    segment_start,
                    segment_end: i + 1,
                });
            }
            current.clear();
            stmt_start = None;
            segment_start = i + 1;
            i += 1;
            continue;
        }
        let ch = sql[i..].chars().next().expect("valid utf-8 boundary");
        let next_i = i + ch.len_utf8();
        if !ch.is_whitespace() {
            stmt_start.get_or_insert(i);
            stmt_end = next_i;
        }
        current.push(ch);
        i = next_i;
    }
    let trimmed = current.trim();
    if !trimmed.is_empty()
        && let Some(start) = stmt_start.take()
    {
        if out.len() >= MAX_LINT_STATEMENTS {
            return Err(SqlLintRefusal::TooManyStatements { max_statements: MAX_LINT_STATEMENTS });
        }
        out.push(StatementSpan {
            start,
            end: stmt_end,
            statement: trimmed.into(),
            segment_start,
            segment_end: sql.len(),
        });
    }
    Ok(out)
}

pub fn tokenize(stmt: &str, grammar: &GrammarProfile) -> Option<Vec<String>> {
    try_tokenize(stmt, grammar).ok()
}

pub fn try_tokenize(stmt: &str, grammar: &GrammarProfile) -> std::result::Result<Vec<String>, TokenizeError> {
    try_tokenize_bounded(stmt, grammar, MAX_LINT_SQL_BYTES, MAX_LINT_TOKENS_PER_STATEMENT)
}

pub fn try_tokenize_bounded(
    stmt: &str,
    grammar: &GrammarProfile,
    max_bytes: usize,
    max_tokens: usize,
) -> std::result::Result<Vec<String>, TokenizeError> {
    if stmt.len() > max_bytes {
        return Err(TokenizeError::InputTooLarge { bytes: stmt.len(), max_bytes });
    }
    // Diagnostic tokens lose their identifier kind. Skip statements with an unresolved name
    // before that spelling can become a catalog match or cross-statement evidence.
    let Ok(opaque) = opaque_identifier_spans(stmt, grammar) else {
        return Err(TokenizeError::OpaqueIdentifier);
    };
    if !opaque.is_empty() {
        return Err(TokenizeError::OpaqueIdentifier);
    }
    let push_token = |tokens: &mut Vec<String>, token: String| -> std::result::Result<(), TokenizeError> {
        if tokens.len() >= max_tokens {
            return Err(TokenizeError::TooManyTokens { max_tokens });
        }
        tokens.push(token);
        Ok(())
    };
    let bytes = stmt.as_bytes();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = extended_token_end(stmt, i, grammar) {
            let end = i + len;
            current.push_str(&stmt[i..end]);
            i = end;
            continue;
        }
        if let Some(end) = quoted_token_end(stmt, i, grammar) {
            current.push_str(&stmt[i..end]);
            i = end;
            continue;
        }
        if let Some(len) = line_comment_len(&stmt[i..], grammar) {
            if !current.is_empty() {
                push_token(&mut tokens, std::mem::take(&mut current))?;
            }
            i += len;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if !current.is_empty() {
                push_token(&mut tokens, std::mem::take(&mut current))?;
            }
            i = block_comment_end(bytes, i, grammar.nested_block_comments).unwrap_or(bytes.len());
            continue;
        }
        let ch = stmt[i..].chars().next().expect("valid utf-8 boundary");
        let next_i = i + ch.len_utf8();
        if ch.is_whitespace() {
            if !current.is_empty() {
                push_token(&mut tokens, std::mem::take(&mut current))?;
            }
        } else if matches!(ch, '(' | ')' | ',' | '=') {
            if !current.is_empty() {
                push_token(&mut tokens, std::mem::take(&mut current))?;
            }
            push_token(&mut tokens, ch.to_string())?;
        } else {
            current.push(ch);
        }
        i = next_i;
    }
    if !current.is_empty() {
        push_token(&mut tokens, current)?;
    }
    Ok(tokens)
}

pub fn clean_identifier_for_grammar(raw: &str, grammar: &GrammarProfile) -> String {
    let raw = raw.trim();
    let strip = |open: char, close: char| {
        raw.strip_prefix(open)
            .and_then(|rest| rest.strip_suffix(close))
            .map(|inner| inner.replace(&format!("{close}{close}"), &close.to_string()))
    };
    if grammar.accept_bracket_identifiers
        && let Some(inner) = strip('[', ']')
    {
        return inner;
    }
    if grammar.accept_backtick_identifiers
        && let Some(inner) = strip('`', '`')
    {
        return inner;
    }
    if let Some(inner) = strip('"', '"') {
        return inner;
    }
    raw.trim_matches(|c| {
        c == '"'
            || (grammar.accept_bracket_identifiers && matches!(c, '[' | ']'))
            || (grammar.accept_backtick_identifiers && c == '`')
    })
    .to_string()
}

pub fn identifier_parts_for_grammar(value: &str, grammar: &GrammarProfile) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut quoted: Option<char> = None;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        part.push(c);
        match quoted {
            Some(close) => {
                if c == close {
                    if chars.peek().copied() == Some(close) {
                        part.push(chars.next().expect("peeked"));
                    } else {
                        quoted = None;
                    }
                }
            }
            None => match c {
                '[' if grammar.accept_bracket_identifiers => quoted = Some(']'),
                '`' if grammar.accept_backtick_identifiers => quoted = Some('`'),
                '"' => quoted = Some('"'),
                '.' => {
                    part.pop();
                    parts.push(clean_identifier_for_grammar(&part, grammar));
                    part.clear();
                }
                _ => {}
            },
        }
    }
    if quoted.is_some() {
        return None;
    }
    parts.push(clean_identifier_for_grammar(&part, grammar));
    (!parts.iter().any(String::is_empty)).then_some(parts)
}

pub fn unquote_ident_for_grammar(raw: &str, grammar: &GrammarProfile) -> String {
    identifier_parts_for_grammar(raw, grammar).map(|parts| parts.join(".")).unwrap_or_else(|| {
        raw.split('.').map(|p| clean_identifier_for_grammar(p, grammar)).collect::<Vec<_>>().join(".")
    })
}

pub fn parse_paren_list(tokens: &[String], start: usize, grammar: &GrammarProfile) -> Option<(Vec<String>, usize)> {
    if tokens.get(start).map(String::as_str) != Some("(") {
        return None;
    }
    let mut cols = Vec::new();
    let mut current: Option<String> = None;
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(start) {
        match tok.as_str() {
            "(" => {
                depth += 1;
            }
            ")" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(col) = current.take() {
                        cols.push(col);
                    }
                    return Some((cols, idx + 1));
                }
            }
            "," if depth == 1 => {
                if let Some(col) = current.take() {
                    cols.push(col);
                }
            }
            other if depth == 1 && current.is_none() => {
                let u = other.to_ascii_uppercase();
                if !matches!(u.as_str(), "ASC" | "DESC" | "NULLS" | "FIRST" | "LAST") {
                    current = Some(unquote_ident_for_grammar(other, grammar));
                }
            }
            _ => {}
        }
    }
    None
}

pub fn split_top_level_commas<'a>(tokens: &'a [String], upper: &'a [String]) -> Vec<(&'a [String], &'a [String])> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.as_str() {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                if start < idx {
                    out.push((&tokens[start..idx], &upper[start..idx]));
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        out.push((&tokens[start..], &upper[start..]));
    }
    out
}
