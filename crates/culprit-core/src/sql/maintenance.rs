//! Classify the leading operation of one complete statement, never a keyword inside text or another command.
use super::lexer::{Token, readings_for_grammar};
use crate::{
    Engine, Error, Result,
    dialect::{CreateIndexGrammar, GrammarProfile, MaintenanceGrammar, MaintenanceKind},
};

pub fn maintenance_statement(text: &str, engine: Engine) -> Result<Option<MaintenanceKind>> {
    maintenance_statement_for_grammar(text, engine.grammar())
}

pub fn maintenance_statement_for_grammar(text: &str, grammar: &GrammarProfile) -> Result<Option<MaintenanceKind>> {
    let statement = super::single_statement_for_grammar(text, grammar)?;
    let readings = readings_for_grammar(statement, grammar)?;
    let mut classifications = readings.iter().map(|tokens| classify(tokens, &grammar.maintenance));
    let first = classifications.next().ok_or_else(invalid)??;
    for classification in classifications {
        if classification? != first {
            return Err(invalid());
        }
    }
    Ok(first)
}

fn classify(tokens: &[Token<'_>], grammar: &MaintenanceGrammar) -> Result<Option<MaintenanceKind>> {
    if !balanced(tokens) {
        return Err(invalid());
    }
    if let Some(create_index_grammar) = &grammar.create_index
        && word(tokens, 0, "CREATE")
    {
        return create_index(tokens, create_index_grammar);
    }
    (grammar.classify_non_create)(tokens)
}

fn create_index(tokens: &[Token<'_>], grammar: &CreateIndexGrammar) -> Result<Option<MaintenanceKind>> {
    let mut at = 1;
    let replacement = word(tokens, at, "OR") && word(tokens, at + 1, "REPLACE");
    if replacement {
        if !grammar.or_replace {
            return Ok(None);
        }
        at += 2;
    }
    while ["UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE", "SPATIAL", "FULLTEXT", "BITMAP"]
        .iter()
        .any(|modifier| word(tokens, at, modifier))
    {
        let allowed = grammar.modifiers.iter().any(|modifier| word(tokens, at, modifier));
        if !allowed {
            return Err(invalid());
        }
        at += 1;
    }
    if !word(tokens, at, "INDEX") {
        return Ok(None);
    }
    at += 1;
    if word(tokens, at, "CONCURRENTLY") {
        if !grammar.concurrently {
            return Err(invalid());
        }
        at += 1;
    }
    if word(tokens, at, "IF") && word(tokens, at + 1, "NOT") && word(tokens, at + 2, "EXISTS") {
        if !grammar.if_not_exists {
            return Err(invalid());
        }
        at += 3;
    }
    // PostgreSQL permits an omitted index name, taking the next keyword ON directly.
    if word(tokens, at, "ON") {
        if !grammar.omitted_name {
            return Err(invalid());
        }
    } else {
        at = name_end(tokens, at).ok_or_else(invalid)?;
    }
    if grammar.using_before_on && word(tokens, at, "USING") {
        at = name_end(tokens, at + 1).ok_or_else(invalid)?;
    }
    if !word(tokens, at, "ON") {
        return Err(invalid());
    }
    at += 1;
    if word(tokens, at, "ONLY") {
        if !grammar.only_after_on {
            return Err(invalid());
        }
        at += 1;
    }
    name_end(tokens, at).ok_or_else(invalid)?;
    Ok(Some(if replacement { MaintenanceKind::IndexReplace } else { MaintenanceKind::IndexCreate }))
}

pub(crate) fn word(tokens: &[Token<'_>], at: usize, value: &str) -> bool {
    matches!(tokens.get(at), Some(Token::Word(word)) if word.eq_ignore_ascii_case(value))
}

pub(crate) fn name_end(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    let identifier = |token: Option<&Token<'_>>| {
        matches!(token, Some(Token::Word(name)) if !name.starts_with('@')) || matches!(token, Some(Token::Quoted(_, _)))
    };
    if !identifier(tokens.get(at)) {
        return None;
    }
    let mut at = at + 1;
    while tokens.get(at) == Some(&Token::Punct('.')) {
        if !identifier(tokens.get(at + 1)) {
            return None;
        }
        at += 2;
    }
    Some(at)
}

pub(crate) fn group_end(tokens: &[Token<'_>], start: usize) -> Option<usize> {
    if tokens.get(start) != Some(&Token::Punct('(')) {
        return None;
    }
    let mut depth = 0usize;
    for (at, token) in tokens.iter().enumerate().skip(start) {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn balanced(tokens: &[Token<'_>]) -> bool {
    let mut depth = 0usize;
    for token in tokens {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => {
                let Some(remaining) = depth.checked_sub(1) else {
                    return false;
                };
                depth = remaining;
            }
            _ => {}
        }
    }
    depth == 0
}

pub(crate) fn invalid() -> Error {
    Error::invalid(crate::t!("collection.invalid_source"))
}

#[cfg(test)]
mod tests;
