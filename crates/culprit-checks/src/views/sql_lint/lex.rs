//! Statement splitting, tokenization, and comment-preserving rewrites for DDL linting,
//! built on [`culprit_core::sql`] lexical primitives.

use culprit_core::dialect::{DashCommentRule, GrammarProfile, LineCommentKind};
use culprit_core::sql::dollar_tag;

use super::unquote_ident;

pub(super) fn compact_sql(stmt: &str) -> String {
    stmt.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn contains_identifier(sql_text: &str, ident: &str) -> bool {
    let lower_sql = sql_text.to_ascii_lowercase();
    let lower_ident = ident.to_ascii_lowercase();
    if lower_ident.is_empty() {
        return false;
    }
    lower_sql.match_indices(&lower_ident).any(|(at, _)| {
        let is_word = |ch: Option<char>| ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let before = lower_sql[..at].chars().last();
        let after = lower_sql[at + lower_ident.len()..].chars().next();
        !is_word(before) && !is_word(after)
    })
}

pub(super) fn split_statements(sql: &str, grammar: &GrammarProfile) -> Vec<String> {
    split_statement_spans(sql, grammar).into_iter().map(|span| span.statement).collect()
}

fn parse_dollar_tag_str(sql: &str) -> Option<&str> {
    let tag = dollar_tag(sql.as_bytes(), 0)?;
    std::str::from_utf8(tag).ok()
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
    let (kind, len) = grammar.line_comment(sql, DashCommentRule::Always)?;
    (kind != LineCommentKind::Hash).then_some(len)
}

fn skip_nested_block_comment(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) {
    chars.next();
    let mut depth = 1usize;
    while let Some((_, ch)) = chars.next() {
        if ch == '/' && chars.peek().map(|(_, next_ch)| *next_ch) == Some('*') {
            chars.next();
            depth += 1;
        } else if ch == '*' && chars.peek().map(|(_, next_ch)| *next_ch) == Some('/') {
            chars.next();
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
    }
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
    let mut dollar_tag: Option<String> = None;
    while let Some((idx, c)) = chars.next() {
        if let Some(ref tag) = dollar_tag {
            current.push(c);
            stmt_end = idx + c.len_utf8();
            if c == '$' && sql[idx..].starts_with(tag.as_str()) {
                for _ in 0..tag.chars().count().saturating_sub(1) {
                    if let Some((end_i, ch)) = chars.next() {
                        current.push(ch);
                        stmt_end = end_i + ch.len_utf8();
                    }
                }
                dollar_tag = None;
            }
            continue;
        }
        if in_single && backslash_escapes && c == '\\' {
            current.push(c);
            if let Some((end_i, next_c)) = chars.next() {
                current.push(next_c);
                stmt_end = end_i + next_c.len_utf8();
            }
            continue;
        }
        if !in_single && !in_double && !in_backtick && !in_bracket {
            if c == '$'
                && let Some(tag) = parse_dollar_tag_str(&sql[idx..])
            {
                if stmt_start.is_none() {
                    stmt_start = Some(idx);
                }
                current.push(c);
                stmt_end = idx + c.len_utf8();
                for _ in 0..tag.chars().count().saturating_sub(1) {
                    if let Some((end_i, ch)) = chars.next() {
                        current.push(ch);
                        stmt_end = end_i + ch.len_utf8();
                    }
                }
                dollar_tag = Some(tag.to_string());
                continue;
            }
            if let Some(len) = line_comment_len(&sql[idx..], grammar) {
                while chars.next_if(|(at, _)| *at < idx + len).is_some() {}
                continue;
            }
            if c == '/' && chars.peek().map(|(_, ch)| *ch) == Some('*') {
                skip_nested_block_comment(&mut chars);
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

pub(super) fn tokenize(stmt: &str, grammar: &GrammarProfile) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut close_delim: Option<char> = None;
    let mut dollar_tag: Option<String> = None;
    let mut chars = stmt.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if let Some(ref tag) = dollar_tag {
            current.push(c);
            if c == '$' && stmt[idx..].starts_with(tag.as_str()) {
                for _ in 0..tag.chars().count().saturating_sub(1) {
                    if let Some((_, ch)) = chars.next() {
                        current.push(ch);
                    }
                }
                dollar_tag = None;
            }
            continue;
        }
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
        if c == '$'
            && let Some(tag) = parse_dollar_tag_str(&stmt[idx..])
        {
            current.push(c);
            for _ in 0..tag.chars().count().saturating_sub(1) {
                if let Some((_, ch)) = chars.next() {
                    current.push(ch);
                }
            }
            dollar_tag = Some(tag.to_string());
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
            skip_nested_block_comment(&mut chars);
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
    tokens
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
