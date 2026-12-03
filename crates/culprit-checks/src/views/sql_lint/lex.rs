//! Statement splitting, tokenization, and comment-preserving rewrites for DDL linting,
//! built on [`culprit_core::sql`] lexical primitives.

use culprit_core::dialect::{DashCommentRule, GrammarProfile};
use culprit_core::sql::{
    block_comment_end, dollar_quote_end, dollar_quoted_end, dollar_tag, escape_string_end, opaque_identifier_spans,
};

use super::unquote_ident;

pub(super) fn compact_sql(stmt: &str) -> String {
    stmt.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn contains_identifier(sql_text: &str, ident: &str, grammar: &GrammarProfile) -> bool {
    let lower_sql = sql_text.to_ascii_lowercase();
    let lower_ident = ident.to_ascii_lowercase();
    if lower_ident.is_empty() || !lower_sql.contains(&lower_ident) {
        return false;
    }
    let Ok(opaque) = opaque_identifier_spans(sql_text, grammar) else { return false };
    lower_sql.match_indices(&lower_ident).any(|(at, matched)| {
        let is_word = |ch: Option<char>| ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let before = lower_sql[..at].chars().last();
        let after = lower_sql[at + lower_ident.len()..].chars().next();
        !is_word(before)
            && !is_word(after)
            && !opaque.iter().any(|span| at < span.end && at + matched.len() > span.start)
    })
}

pub(super) fn split_statements(sql: &str, grammar: &GrammarProfile) -> Vec<String> {
    split_statement_spans(sql, grammar).into_iter().map(|span| span.statement).collect()
}

/// Quoting beyond the ASCII name and string delimiters handled in this module.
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
        // A linted script can have opaque routine bodies outside the ordinary read grammar.
        return dollar_quote_end(grammar, sql).unwrap_or(Some(sql.len())).or_else(|| {
            let tag = dollar_tag(sql.as_bytes(), 0)?;
            Some(dollar_quoted_end(sql.as_bytes(), 0, tag).unwrap_or(sql.len()))
        });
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

fn skip_block_comment(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
    text: &str,
    start: usize,
    grammar: &GrammarProfile,
) {
    let end = block_comment_end(text.as_bytes(), start, grammar.nested_block_comments).unwrap_or(text.len());
    while chars.next_if(|(at, _)| *at < end).is_some() {}
}

pub(super) struct StatementSpan {
    pub start: usize,
    pub end: usize,
    pub statement: String,
    /// The enclosing source segment includes trivia omitted from the diagnostic span.
    pub segment_start: usize,
    pub segment_end: usize,
}

pub(super) fn split_statement_spans(sql: &str, grammar: &GrammarProfile) -> Vec<StatementSpan> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut stmt_start: Option<usize> = None;
    let mut stmt_end: usize = 0;
    let mut segment_start = 0;
    let mut chars = sql.char_indices().peekable();
    let mut in_single = false;
    let mut backslash_escapes = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_bracket = false;
    while let Some((idx, c)) = chars.next() {
        if in_single && backslash_escapes && c == '\\' {
            current.push(c);
            if let Some((end_i, next_c)) = chars.next() {
                current.push(next_c);
                stmt_end = end_i + next_c.len_utf8();
            }
            continue;
        }
        if !in_single && !in_double && !in_backtick && !in_bracket {
            if let Some(len) = extended_token_end(sql, idx, grammar) {
                stmt_start.get_or_insert(idx);
                stmt_end = idx + len;
                current.push_str(&sql[idx..stmt_end]);
                while chars.next_if(|(at, _)| *at < stmt_end).is_some() {}
                continue;
            }
            if let Some(len) = line_comment_len(&sql[idx..], grammar) {
                while chars.next_if(|(at, _)| *at < idx + len).is_some() {}
                continue;
            }
            if c == '/' && chars.peek().map(|(_, ch)| *ch) == Some('*') {
                skip_block_comment(&mut chars, sql, idx, grammar);
                current.push(' ');
                continue;
            }
            if c == ';' {
                let trimmed = current.trim();
                if !trimmed.is_empty()
                    && let Some(start) = stmt_start.take()
                {
                    out.push(StatementSpan {
                        start,
                        end: idx + 1,
                        statement: trimmed.into(),
                        segment_start,
                        segment_end: idx + 1,
                    });
                }
                current.clear();
                stmt_start = None;
                segment_start = idx + 1;
                continue;
            }
        }
        if c == '\'' && !in_double && !in_backtick && !in_bracket {
            if in_single && let Some((end, _)) = chars.next_if(|(_, next)| *next == '\'') {
                current.push_str("''");
                stmt_end = end + 1;
                continue;
            }
            in_single = !in_single;
            if in_single {
                backslash_escapes = single_quote_escapes(grammar, &sql[..idx]);
            }
        } else if c == '"' && !in_single && !in_backtick && !in_bracket {
            in_double = !in_double;
        } else if c == '`' && !in_single && !in_double && !in_bracket {
            in_backtick = !in_backtick;
        } else if c == '[' && !in_single && !in_double && !in_backtick && !in_bracket {
            in_bracket = true;
        } else if c == ']' && in_bracket {
            if chars.peek().map(|(_, next_c)| *next_c) == Some(']') {
                current.push(c);
                if let Some((end_i, next_c)) = chars.next() {
                    current.push(next_c);
                    stmt_end = end_i + next_c.len_utf8();
                }
                continue;
            }
            in_bracket = false;
        }
        if !c.is_whitespace() {
            if stmt_start.is_none() {
                stmt_start = Some(idx);
            }
            stmt_end = idx + c.len_utf8();
        }
        current.push(c);
    }
    let trimmed = current.trim();
    if !trimmed.is_empty()
        && let Some(start) = stmt_start.take()
    {
        out.push(StatementSpan {
            start,
            end: stmt_end,
            statement: trimmed.into(),
            segment_start,
            segment_end: sql.len(),
        });
    }
    out
}

pub(super) fn tokenize(stmt: &str, grammar: &GrammarProfile) -> Option<Vec<String>> {
    // Diagnostic tokens lose their identifier kind. Skip statements with an unresolved name
    // before that spelling can become a catalog match or cross-statement evidence.
    if !opaque_identifier_spans(stmt, grammar).ok()?.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut close_delim: Option<char> = None;
    let mut chars = stmt.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if let Some(q) = close_delim {
            current.push(c);
            if q == '\'' && c == '\\' {
                if let Some((_, next_c)) = chars.next() {
                    current.push(next_c);
                }
                continue;
            }
            if c == q {
                if chars.peek().map(|(_, next_c)| *next_c) == Some(q) {
                    if let Some((_, next_c)) = chars.next() {
                        current.push(next_c);
                    }
                    continue;
                }
                close_delim = None;
            }
            continue;
        }
        if let Some(len) = extended_token_end(stmt, idx, grammar) {
            let end = idx + len;
            current.push_str(&stmt[idx..end]);
            while chars.next_if(|(at, _)| *at < end).is_some() {}
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            close_delim = Some(c);
            current.push(c);
            continue;
        }
        if c == '[' {
            close_delim = Some(']');
            current.push(c);
            continue;
        }
        if let Some(len) = line_comment_len(&stmt[idx..], grammar) {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            while chars.next_if(|(at, _)| *at < idx + len).is_some() {}
            continue;
        }
        if c == '/' && chars.peek().map(|(_, ch)| *ch) == Some('*') {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            skip_block_comment(&mut chars, stmt, idx, grammar);
            continue;
        }
        if c.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else if matches!(c, '(' | ')' | ',' | '=') {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            tokens.push(c.to_string());
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Some(tokens)
}

pub(super) fn parse_paren_list(tokens: &[String], start: usize) -> Option<(Vec<String>, usize)> {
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
                    current = Some(unquote_ident(other));
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn split_top_level_commas<'a>(
    tokens: &'a [String],
    upper: &'a [String],
) -> Vec<(&'a [String], &'a [String])> {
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
