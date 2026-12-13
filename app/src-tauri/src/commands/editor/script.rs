//! Editor batch directives over the admitted lossless scanner.
use culprit_model::ResolvedEngine;
use culprit_model::dialect::GrammarProfile;
use culprit_model::sql::scanner::{RawSpan, ScanOptions, scan_spans};
use std::borrow::Cow;

#[derive(serde::Serialize)]
pub(crate) struct PreparedEditorSql {
    statements: Vec<String>,
    can_open: bool,
}

pub(super) fn prepare(sql: &str, engine: ResolvedEngine) -> PreparedEditorSql {
    let grammar = engine.grammar();
    let sql = without_configuration(sql, grammar);
    let mut statements = Vec::new();
    let mut start = 0;
    let mut offset = 0;
    let mut code = String::new();
    let mut has_statement = false;
    scan_spans(&sql, ScanOptions::for_editor(grammar), |span| {
        let at = offset;
        offset += span_len(span);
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
    let can_open = !statements.is_empty()
        && (engine.abilities().writes
            || statements.iter().all(|text| culprit_model::sql::reads_only_for_grammar(text, engine)));
    PreparedEditorSql { statements, can_open }
}

fn span_len(span: RawSpan<'_>) -> usize {
    match span {
        RawSpan::Semicolon => 1,
        RawSpan::Whitespace(raw)
        | RawSpan::OpaqueText(raw)
        | RawSpan::Placeholder(raw)
        | RawSpan::Marker(raw)
        | RawSpan::Guid(raw)
        | RawSpan::Number(raw)
        | RawSpan::Word(raw)
        | RawSpan::Punct(raw)
        | RawSpan::LineComment { raw, .. }
        | RawSpan::BlockComment { raw, .. }
        | RawSpan::StringLiteral { raw, .. }
        | RawSpan::QuotedIdentifier { raw, .. }
        | RawSpan::DollarString { raw, .. } => raw.len(),
    }
}

fn batch_line(sql: &str, at: usize, after_word: usize) -> Option<(usize, usize)> {
    let line_start = sql[..at].rfind('\n').map_or(0, |end| end + 1);
    if !sql[line_start..at].bytes().all(|byte| matches!(byte, b' ' | b'\t')) {
        return None;
    }
    let line_end = sql[after_word..].find('\n').map_or(sql.len(), |len| after_word + len);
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
    let mut offset = 0;
    let mut keep_from = 0;
    let mut result = String::new();
    scan_spans(sql, ScanOptions::for_editor(grammar), |span| {
        if headers.peek() == Some(&offset) {
            let beginning = sql[..offset].rfind('\n').map_or(0, |end| end + 1);
            result.push_str(&sql[keep_from..beginning]);
            let mut lines = sql[offset..].split_inclusive('\n');
            keep_from = offset + lines.next().expect("header is nonempty").len();
            for setting in lines.take_while(|line| is_configuration_setting(line.trim())) {
                keep_from += setting.len();
            }
        }
        offset += span_len(span);
        while headers.next_if(|at| *at < offset).is_some() {}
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_portable_roster::engine_ids;

    #[test]
    fn splits_only_outside_the_admitted_engines_literals_and_client_directives() {
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, statement, separator) in [
            (engine_ids::MSSQL, r"SELECT 'C:\' AS [a]];b]", "\nGO 2 -- batch\n"),
            (engine_ids::MSSQL, "SELECT 'a\nGO 2 -- part of the value\nb'", "\nGO 2 -- batch\n"),
            (engine_ids::POSTGRES, r"SELECT E'a\';b' AS p, '<table>'", ";\n"),
            (engine_ids::YUGABYTE, "SELECT $$a;\nGO\n<column>$$", ";\n"),
            (engine_ids::MYSQL, r"SELECT 'a\';b' AS `a;b`", ";\n"),
            (engine_ids::SQLITE, r"SELECT 'C:\' AS `a;b`", ";\n"),
            (engine_ids::CLICKHOUSE, r"SELECT 'a\';b'", ";\n"),
        ] {
            let engine = roster.require(&engine).unwrap();
            let sql = format!("{statement}{separator}SELECT 2;");
            let prepared = prepare(&sql, engine);
            assert_eq!(prepared.statements, [statement, "SELECT 2"], "{}", engine.id());
            assert!(prepared.can_open, "{}", engine.id());
        }
    }

    #[test]
    fn skips_configuration_comments_and_non_sql_templates_but_keeps_real_statements() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&engine_ids::MYSQL).unwrap();
        let sql = "[mysqld]
performance_schema=ON

-- Example
ALTER TABLE <table_name> DROP COLUMN <column>;
            OPTION (RECOMPILE);
SELECT '<table>…'; -- no further SQL";
        assert_eq!(prepare(sql, engine).statements, ["SELECT '<table>…'"]);
        assert!(prepare("-- hold; SELECT 1;", engine).statements.is_empty());
    }

    #[test]
    fn client_directives_belong_to_the_selected_grammar_and_preserve_literal_contents() {
        let roster = culprit_portable_roster::builtin_roster();
        let server = roster.require(&engine_ids::MYSQL).unwrap();
        let statement = "SELECT 'left\n[mysqld]\nx=1\nright'";
        assert_eq!(prepare(statement, server).statements, [statement]);
        let script = "SELECT 1\nGO\nSELECT 2";
        assert_eq!(prepare(script, server).statements, [script]);
        let other = roster.require(&engine_ids::MSSQL).unwrap();
        let quoted = "SELECT\n[mysqld]\nFROM settings";
        assert_eq!(prepare(quoted, other).statements, [quoted]);
    }

    #[test]
    fn does_not_offer_a_write_on_a_read_only_engine() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&engine_ids::SQLITE).unwrap();
        assert!(!prepare("SELECT 1; DELETE FROM orders;", engine).can_open);
    }
}
