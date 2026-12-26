//! Captured SQL may carry the names, types and values of its parameters. The engine reads them. Only complete
//! placeholder tokens are replaced, and the user still reviews the text.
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

/// What a captured statement says about its own parameters.
pub struct StatementParameters<'a> {
    /// The names and types in front of the statement.
    pub declaration: Option<&'a str>,
    pub statement: &'a str,
    /// The literal that each parameter had, by its name in lower case. An incomplete one doesn't belong here.
    pub values: BTreeMap<String, &'a str>,
}

/// From the captured text and, if the plan kept them, the values it was compiled for.
pub type ReadStatementParameters = for<'a> fn(&'a str, Option<&'a str>, &GrammarProfile) -> StatementParameters<'a>;

pub fn prepare_captured_query(
    policy: &PlanPolicy,
    text: &str,
    parameters: Option<&str>,
    compiled: Option<&str>,
) -> CapturedEditorQuery {
    let options = ScanOptions::for_editor(policy.grammar);
    let StatementParameters { declaration, statement, values } = match policy.plan.captured_parameters {
        Some(read) => read(text, compiled, policy.grammar),
        None => StatementParameters { declaration: None, statement: text, values: BTreeMap::new() },
    };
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
        // A system variable such as `@@version` and a part of a longer name are no parameters.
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
        parameters: parameters.or(declaration).map(str::to_owned),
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
