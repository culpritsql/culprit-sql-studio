//! Editor batch directives over the admitted lossless scanner.
use culprit_core::ResolvedEngine;
use culprit_model::sql::scanner::{RawSpan, ScanOptions, scan_spans};

#[derive(serde::Serialize)]
pub(crate) struct PreparedEditorSql {
    statements: Vec<String>,
    can_open: bool,
}

pub(super) fn prepare(sql: &str, engine: ResolvedEngine) -> PreparedEditorSql {
    let sql = without_configuration(sql);
    let mut statements = Vec::new();
    let mut start = 0;
    let mut offset = 0;
    let mut code = String::new();
    let mut has_statement = false;
    scan_spans(&sql, ScanOptions::for_editor(engine.grammar()), |span| {
        let at = offset;
        offset += span_len(span);
        if at < start {
            return true;
        }
        let separator = match span {
            RawSpan::Semicolon => Some((at, offset)),
            RawSpan::Word(word) if word.eq_ignore_ascii_case("go") => go_line(&sql, at, offset),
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
            || statements.iter().all(|text| culprit_core::sql::reads_only_for_grammar(text, engine)));
    PreparedEditorSql { statements, can_open }
}

fn span_len(span: RawSpan<'_>) -> usize {
    match span {
        RawSpan::Semicolon => 1,
        RawSpan::Whitespace(raw)
        | RawSpan::OpaqueText(raw)
        | RawSpan::Placeholder(raw)
        | RawSpan::Marker(raw)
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

fn go_line(sql: &str, at: usize, after_word: usize) -> Option<(usize, usize)> {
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

fn without_configuration(sql: &str) -> String {
    let mut in_section = false;
    let mut result = String::new();
    for line in sql.split_inclusive('\n') {
        let text = line.trim();
        if text.eq_ignore_ascii_case("[mysqld]") {
            in_section = true;
            continue;
        }
        if in_section && is_configuration_setting(text) {
            continue;
        }
        in_section = false;
        result.push_str(line);
    }
    result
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
    use culprit_core::engine_ids;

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
    fn does_not_offer_a_write_on_a_read_only_engine() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&engine_ids::SQLITE).unwrap();
        assert!(!prepare("SELECT 1; DELETE FROM orders;", engine).can_open);
    }
}
