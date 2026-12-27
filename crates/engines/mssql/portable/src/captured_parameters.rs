//! The parameters of a captured statement: `(@id int)SELECT …`, and the values that its plan was compiled for,
//! `@id=(42),@name=N'x'`.
use culprit_model::GrammarProfile;
use culprit_model::sql::StatementParameters;
use culprit_model::sql::scanner::{RawSpan, ScanOptions, scan_spanned};
use std::collections::BTreeMap;

pub(crate) fn read<'a>(text: &'a str, compiled: Option<&'a str>, grammar: &GrammarProfile) -> StatementParameters<'a> {
    let options = ScanOptions::for_editor(grammar);
    let (declaration, statement) = split_declaration(text, options);
    let values = compiled.map(|raw| compiled_literals(raw, options)).unwrap_or_default();
    StatementParameters { declaration, statement, values }
}

fn split_declaration<'a>(sql: &'a str, options: ScanOptions<'_>) -> (Option<&'a str>, &'a str) {
    let Some(inside) = sql.trim_start().strip_prefix('(').filter(|rest| rest.trim_start().starts_with('@')) else {
        return (None, sql);
    };
    let mut depth = 1;
    let mut split = None;
    scan_spanned(inside, options, |start, end, span| {
        match span {
            RawSpan::Punct("(") => depth += 1,
            RawSpan::Punct(")") => {
                depth -= 1;
                if depth == 0 {
                    let body = inside[end..].trim_start();
                    if !body.is_empty() {
                        split = Some((Some(inside[..start].trim()), body));
                    }
                    return false;
                }
            }
            _ => {}
        }
        true
    });
    split.unwrap_or((None, sql))
}

fn compiled_literals<'a>(raw: &'a str, options: ScanOptions<'_>) -> BTreeMap<String, &'a str> {
    let mut result = BTreeMap::new();
    let mut start = 0;
    let mut insert = |part: &'a str| {
        if let Some((name, value)) = part.split_once('=')
            && let Some(literal) = compiled_literal(value.trim(), options)
        {
            result.insert(name.trim().to_ascii_lowercase(), literal);
        }
    };
    scan_spanned(raw, options, |at, end, span| {
        if let RawSpan::Punct(",") = span {
            insert(&raw[start..at]);
            start = end;
        }
        true
    });
    insert(&raw[start..]);
    result
}

fn compiled_literal<'a>(value: &'a str, options: ScanOptions<'_>) -> Option<&'a str> {
    let value = value.strip_prefix('(').and_then(|inner| inner.strip_suffix(')')).unwrap_or(value).trim();
    if value.eq_ignore_ascii_case("NULL") {
        return Some(value);
    }
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    let mut accepted = false;
    scan_spanned(unsigned, options, |_, end, span| {
        accepted = end == unsigned.len()
            && match span {
                RawSpan::Number(_) => true,
                RawSpan::StringLiteral { closed: true, .. } => unsigned == value,
                _ => false,
            };
        false
    });
    accepted.then_some(value)
}

#[cfg(test)]
mod tests;
