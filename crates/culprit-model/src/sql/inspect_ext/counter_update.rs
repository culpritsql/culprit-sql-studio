//! Bind an UPDATE to the specific assigned column returned by its native syntax.

use super::{relation_from_tokens, write_relation};
use crate::dialect::{
    CounterReturn, DoubleQuote, GrammarProfile,
    maintenance::{group_end, name_end, word},
};
use crate::sql::{
    lexer::{Token, lex_for_grammar},
    statement_body_for_grammar,
};
use crate::{PlanRelationName, SqlIdent};

/// Returning the value is distinct from adding to it and from isolating that one assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnedUpdate {
    pub target: PlanRelationName,
    pub column: SqlIdent,
    pub increments: bool,
    pub isolated: bool,
}

pub fn isolated_counter_update_for_grammar(text: &str, grammar: &GrammarProfile, column: &str) -> bool {
    returned_update_for_grammar(text, grammar)
        .is_some_and(|update| update.isolated && update.column.as_str().eq_ignore_ascii_case(column))
}

/// The target of SET must be a name. An expression can refer to that exact column
/// even if an unknown quoted name would fall back to a string. Allocator advice
/// separately requires every reading to prove the same isolated operation.
pub fn returned_update_for_grammar(text: &str, grammar: &GrammarProfile) -> Option<ReturnedUpdate> {
    let output = grammar.counter_return?;
    let text = statement_body_for_grammar(text, grammar);
    let read = |mode| returned_update(&lex_for_grammar(text, grammar, mode).ok()?, grammar, output);
    let string_fallback = |mode: &crate::dialect::SqlMode| {
        grammar.unambiguous_double_quoted_identifiers && mode.double_quote == DoubleQuote::String
    };
    let modes = grammar.modes.iter().copied();
    let mut required = modes.clone().filter(|mode| !string_fallback(mode));
    let mut update = read(required.next()?)?;
    if !required.all(|mode| read(mode).as_ref() == Some(&update)) {
        return None;
    }
    let complete = modes.filter(string_fallback).all(|mode| read(mode).as_ref() == Some(&update));
    update.isolated &= complete;
    Some(update)
}

fn returned_update(tokens: &[Token<'_>], grammar: &GrammarProfile, output: CounterReturn) -> Option<ReturnedUpdate> {
    let tokens = match tokens {
        [one @ .., Token::Semicolon(_)] => one,
        _ => tokens,
    };
    if !word(tokens, 0, "UPDATE") {
        return None;
    }
    let target = write_relation(tokens, grammar)?;
    let set = name_end(tokens, 1)?;
    if !word(tokens, set, "SET") {
        return None;
    }
    let body = &tokens[set + 1..];
    let end = boundary(body, |at| {
        word(body, at, "WHERE")
            || word(body, at, "FROM")
            || matches!(output, CounterReturn::Projection { clause, .. } if word(body, at, clause))
    })?;
    let assignments = expressions(&body[..end])?;
    let mut selected = None;
    for assignment in &assignments {
        let (column, increments) = assigned_column(assignment, &target, grammar, output)?;
        if !increments && assignments.len() != 1 {
            continue;
        }
        if selected.replace((column, increments)).is_some() {
            return None;
        }
    }
    let (column, increments) = selected?;
    let single_result = match output {
        CounterReturn::Function(_) => {
            if !increments {
                return None;
            }
            true
        }
        CounterReturn::Projection { clause, updated_row, .. } => {
            projected_results(body, clause, updated_row, &target, &column, grammar)? == 1
        }
    };
    Some(ReturnedUpdate { target, column, increments, isolated: assignments.len() == 1 && single_result })
}

/// Verify that one direct result is the updated column. Sending OUTPUT into another
/// table or returning an expression or a prior value gives the caller no such result.
fn projected_results(
    body: &[Token<'_>],
    clause: &str,
    updated_row: Option<&str>,
    target: &PlanRelationName,
    column: &SqlIdent,
    grammar: &GrammarProfile,
) -> Option<usize> {
    let at = boundary(body, |at| word(body, at, clause))?;
    let projection = body.get(at + 1..)?;
    let end = boundary(projection, |at| word(projection, at, "FROM") || word(projection, at, "WHERE"))?;
    let projected = &projection[..end];
    if (0..projected.len()).any(|at| word(projected, at, "INTO")) {
        return None;
    }
    let results = expressions(projected)?;
    results
        .iter()
        .any(|tokens| {
            let name = match updated_row {
                Some(row) if tokens.len() == 3 && word(tokens, 0, row) && tokens[1] == Token::Punct('.') => {
                    &tokens[2..]
                }
                Some(_) => return false,
                None => tokens,
            };
            target_column(name, target, grammar).as_ref() == Some(column)
        })
        .then_some(results.len())
}

/// Only an addition to this exact target column can establish a counter increment.
fn assigned_column(
    tokens: &[Token<'_>],
    target: &PlanRelationName,
    grammar: &GrammarProfile,
    output: CounterReturn,
) -> Option<(SqlIdent, bool)> {
    let end = name_end(tokens, 0)?;
    let column = target_column(&tokens[..end], target, grammar)?;
    let value = match &tokens[end..] {
        [Token::Punct('+'), Token::Punct('='), added @ ..]
            if matches!(output, CounterReturn::Projection { add_assignment: true, .. }) =>
        {
            return Some((column, single_addend(added)));
        }
        [Token::Punct('='), expression @ ..] => expression,
        _ => return None,
    };
    let value = match output {
        CounterReturn::Function(name) if word(value, 0, name) && group_end(value, 1) == Some(value.len()) => {
            &value[2..value.len() - 1]
        }
        CounterReturn::Function(_) => return Some((column, false)),
        _ => value,
    };
    let increments = name_end(value, 0).is_some_and(|end| {
        value.get(end) == Some(&Token::Punct('+'))
            && single_addend(&value[end + 1..])
            && target_column(&value[..end], target, grammar).as_ref() == Some(&column)
    });
    Some((column, increments))
}

/// A positive integer or a single parameter can supply the increment. A longer
/// expression may undo the addition or produce an unrelated result.
fn single_addend(tokens: &[Token<'_>]) -> bool {
    let positive_integer = |digits: &[Token<'_>]| {
        digits.iter().all(|t| matches!(t, Token::Punct('0'..='9')))
            && digits.iter().any(|t| matches!(t, Token::Punct('1'..='9')))
    };
    match tokens {
        [Token::Punct('?')] | [Token::Punct(':' | '@'), Token::Word(_)] => true,
        [Token::Word(parameter)] => parameter.starts_with('@') && !parameter.starts_with("@@"),
        [Token::Punct('$'), digits @ ..] => positive_integer(digits),
        _ => positive_integer(tokens),
    }
}

fn target_column(tokens: &[Token<'_>], target: &PlanRelationName, grammar: &GrammarProfile) -> Option<SqlIdent> {
    if name_end(tokens, 0)? != tokens.len() {
        return None;
    }
    if tokens.len() > 1 {
        let qualifier = relation_from_tokens(&tokens[..tokens.len() - 2], grammar)?;
        if qualifier.relation != target.relation
            || qualifier.schema.is_some() && qualifier.schema != target.schema
            || qualifier.catalog.is_some() && qualifier.catalog != target.catalog
        {
            return None;
        }
    }
    Some(relation_from_tokens(tokens.last_chunk::<1>()?, grammar)?.relation)
}

fn expressions<'a, 's>(mut tokens: &'a [Token<'s>]) -> Option<Vec<&'a [Token<'s>]>> {
    let mut parts = Vec::new();
    loop {
        let end = boundary(tokens, |at| tokens[at] == Token::Punct(','))?;
        if end == 0 {
            return None;
        }
        parts.push(&tokens[..end]);
        if end == tokens.len() {
            return Some(parts);
        }
        tokens = &tokens[end + 1..];
    }
}

/// A subquery's clause or an argument separator inside a call cannot end an outer expression.
fn boundary(tokens: &[Token<'_>], stop: impl Fn(usize) -> bool) -> Option<usize> {
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        if stop(at) {
            break;
        }
        at = match token {
            Token::Punct('(') => group_end(tokens, at)?,
            Token::Punct(')') => return None,
            _ => at + 1,
        };
    }
    Some(at)
}
