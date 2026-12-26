//! Editor batch directives over the admitted lossless scanner.
use crate::dialect::GrammarProfile;
use crate::sql::scanner::{RawSpan, ScanOptions, scan_spanned};
use std::borrow::Cow;

mod captured;
pub use captured::{CapturedEditorQuery, ReadStatementParameters, StatementParameters, prepare_captured_query};

#[derive(serde::Serialize, ts_rs::TS, Debug)]
pub struct PreparedEditorSql {
    pub statements: Vec<String>,
    pub can_open: bool,
}

/// Split complete statements, then ask the host whether each can be offered for editing.
/// Opening this text never authorizes execution.
pub fn prepare_editor_sql(sql: &str, grammar: &GrammarProfile, permits: impl Fn(&str) -> bool) -> PreparedEditorSql {
    let sql = without_configuration(sql, grammar);
    let mut statements = Vec::new();
    let mut start = 0;
    let mut code = String::new();
    let mut has_statement = false;
    scan_spanned(&sql, ScanOptions::for_editor(grammar), |at, offset, span| {
        if at < start {
            return true;
        }
        let separator = match span {
            RawSpan::Semicolon => Some((at, offset)),
            RawSpan::Word(word) if grammar.editor_batch_word.is_some_and(|batch| word.eq_ignore_ascii_case(batch)) => {
                batch_line(&sql, at, offset)
            }
            _ => None,
        };
        if let Some((end, next)) = separator {
            push_statement(&mut statements, &sql[start..end], &code, has_statement);
            start = next;
            code.clear();
            has_statement = false;
        } else {
            match span {
                RawSpan::Word(raw)
                | RawSpan::Number(raw)
                | RawSpan::Punct(raw)
                | RawSpan::Placeholder(raw)
                | RawSpan::Marker(raw)
                | RawSpan::Whitespace(raw) => {
                    code.push_str(raw);
                    has_statement |= !matches!(span, RawSpan::Whitespace(_));
                }
                RawSpan::BlockComment { .. } | RawSpan::LineComment { .. } => code.push(' '),
                _ => {
                    code.push(' ');
                    has_statement = true;
                }
            }
        }
        true
    });
    push_statement(&mut statements, &sql[start..], &code, has_statement);
    let can_open = !statements.is_empty() && statements.iter().all(|text| permits(text));
    PreparedEditorSql { statements, can_open }
}

fn batch_line(sql: &str, at: usize, after_word: usize) -> Option<(usize, usize)> {
    let line_start = sql[..at].rfind(['\r', '\n']).map_or(0, |end| end + 1);
    if !sql[line_start..at].bytes().all(|byte| matches!(byte, b' ' | b'\t')) {
        return None;
    }
    let line_end = sql[after_word..].find(['\r', '\n']).map_or(sql.len(), |len| after_word + len);
    let tail = &sql[after_word..line_end];
    let argument = tail.split_once("--").map_or(tail, |(before, _)| before).trim();
    argument.bytes().all(|byte| byte.is_ascii_digit()).then_some((line_start, line_end))
}

fn push_statement(statements: &mut Vec<String>, statement: &str, code: &str, has_statement: bool) {
    let has_placeholder = code
        .split_inclusive('>')
        .filter_map(|segment| segment.strip_suffix('>')?.rsplit_once('<').map(|(_, name)| name))
        .any(is_placeholder);
    if !has_statement || code.contains('…') || has_placeholder {
        return;
    }
    let code = code.trim_start();
    if code.get(..6).is_some_and(|prefix| prefix.eq_ignore_ascii_case("option"))
        && code[6..].trim_start().starts_with('(')
    {
        return;
    }
    statements.push(statement.trim().to_owned());
}

fn is_placeholder(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(name.as_str(), "table" | "column")
        || name.starts_with("the statement")
        || name.split_once('_').is_some_and(|(first, rest)| {
            !first.is_empty()
                && first.bytes().all(|byte| byte.is_ascii_alphabetic())
                && !rest.is_empty()
                && rest.bytes().all(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        })
}

fn without_configuration<'a>(sql: &'a str, grammar: &GrammarProfile) -> Cow<'a, str> {
    let Some(header) = grammar.editor_configuration_section else { return Cow::Borrowed(sql) };
    let mut line_start = 0;
    let mut headers = Vec::new();
    for line in sql.split_inclusive('\n') {
        if line.trim().eq_ignore_ascii_case(header) {
            headers.push(line_start + line.len() - line.trim_start().len());
        }
        line_start += line.len();
    }
    if headers.is_empty() {
        return Cow::Borrowed(sql);
    }

    // Only a token boundary can open a configuration section. A header inside a
    // multiline literal or comment belongs to the SQL that contains it.
    let mut headers = headers.into_iter().peekable();
    let mut keep_from = 0;
    let mut result = String::new();
    scan_spanned(sql, ScanOptions::for_editor(grammar), |offset, end, _| {
        if headers.peek() == Some(&offset) {
            let beginning = sql[..offset].rfind('\n').map_or(0, |end| end + 1);
            result.push_str(&sql[keep_from..beginning]);
            let mut lines = sql[offset..].split_inclusive('\n');
            keep_from = offset + lines.next().expect("header is nonempty").len();
            for setting in lines.take_while(|line| is_configuration_setting(line.trim())) {
                keep_from += setting.len();
            }
        }
        while headers.next_if(|at| *at < end).is_some() {}
        headers.peek().is_some()
    });
    if keep_from == 0 {
        return Cow::Borrowed(sql);
    }
    result.push_str(&sql[keep_from..]);
    Cow::Owned(result)
}

fn is_configuration_setting(line: &str) -> bool {
    line.split_once('=').is_some_and(|(key, value)| {
        let key = key.trim_end();
        !key.is_empty()
            && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && !value.is_empty()
            && !value.contains(';')
    })
}
