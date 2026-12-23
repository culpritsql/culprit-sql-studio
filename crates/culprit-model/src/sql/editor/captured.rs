//! Captured SQL may carry a parameter declaration and compiled values from a native plan.
//! Expand only complete placeholder tokens and literal values. The user still reviews the text.
use super::{RawSpan, ScanOptions, scan_spanned};
use crate::{GrammarProfile, PlanPolicy, sql::main_statement};
use std::collections::{BTreeMap, BTreeSet};

const MAX_EDITABLE_PLACEHOLDERS: usize = 10;
/// Avoid multiplying a large compiled literal by every reference in a captured statement.
const MAX_SUBSTITUTION_BYTES: usize = 1024 * 1024;

#[derive(Debug, serde::Serialize, ts_rs::TS)]
pub struct CapturedEditorQuery {
    pub body: String,
    pub parameters: Option<String>,
    pub substituted: bool,
    pub placeholders: usize,
    pub can_open: bool,
}

pub fn prepare_captured_query(
    policy: &PlanPolicy,
    text: &str,
    parameters: Option<&str>,
    compiled: Option<&str>,
) -> CapturedEditorQuery {
    let options = ScanOptions::for_editor(policy.grammar);
    let at_parameters = policy.plan.at_prefixed_compiled_parameters;
    let (leading, statement) = if at_parameters { split_declaration(text, options) } else { (None, text) };
    let values = compiled.filter(|_| at_parameters).map(|raw| compiled_literals(raw, options)).unwrap_or_default();
    let mut remaining = BTreeSet::new();
    let mut positional = 0;
    let mut expansion_budget = MAX_SUBSTITUTION_BYTES;
    let mut body = String::new();
    let mut copied = 0;
    scan_spanned(statement, options, |start, end, span| {
        let RawSpan::Placeholder(token) = span else { return true };
        if token == "?" {
            positional += 1;
            return true;
        }
        // SQL Server system variables and embedded identifier fragments are not parameters.
        if token.starts_with('@') && statement[..start].ends_with(|c: char| c == '@' || c == '_' || c.is_alphanumeric())
        {
            return true;
        }
        let name = token.to_ascii_lowercase();
        if let Some(value) = values.get(&name).filter(|value| value.len() <= expansion_budget) {
            body.push_str(&statement[copied..start]);
            body.push_str(value);
            copied = end;
            expansion_budget -= value.len();
        } else {
            remaining.insert(name);
        }
        true
    });
    body.push_str(&statement[copied..]);
    let substituted = copied > 0;
    let placeholders = positional + remaining.len();
    let parameterized = substituted || placeholders > 0;
    CapturedEditorQuery {
        body,
        parameters: parameters.or(leading).map(str::to_owned),
        substituted,
        placeholders,
        can_open: placeholders <= MAX_EDITABLE_PLACEHOLDERS && !(parameterized && is_write(statement, policy.grammar)),
    }
}

fn is_write(text: &str, grammar: &GrammarProfile) -> bool {
    let verb = main_statement(text, grammar).split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or_default();
    ["DELETE", "UPDATE", "INSERT", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP"]
        .iter()
        .any(|write| verb.eq_ignore_ascii_case(write))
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
