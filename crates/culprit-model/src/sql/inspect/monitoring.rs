//! Monitoring can remove work from a diagnosis. Every relation and every lexical
//! interpretation must support that decision. Unresolved SQL stays in the workload.

use super::{Token, catalog_spelling_matches, identifier_without_escapes, lex_for_grammar};
use crate::dialect::maintenance::{name_end, word};
use crate::{GrammarProfile, MonitoringProfile};

impl MonitoringProfile {
    pub fn classifies(self, text: &str, grammar: &GrammarProfile) -> bool {
        !grammar.modes.is_empty()
            && grammar.modes.iter().all(|mode| {
                lex_for_grammar(text, grammar, *mode).is_ok_and(|tokens| self.classifies_reading(&tokens, grammar))
            })
    }

    fn classifies_reading(self, tokens: &[Token<'_>], grammar: &GrammarProfile) -> bool {
        let tokens = match tokens {
            [statement @ .., Token::Semicolon(_)] => statement,
            _ => tokens,
        };
        if tokens.iter().any(|token| matches!(token, Token::Semicolon(_) | Token::OpaqueIdentifier(_))) {
            return false;
        }
        if self.statement_keywords.iter().any(|keyword| word(tokens, 0, keyword)) {
            return tokens.len() > 1
                && !(1..tokens.len()).any(|at| word(tokens, at, "select") || word(tokens, at, "from"));
        }
        if !word(tokens, 0, "select") {
            return false;
        }
        if let [_, function, Token::Punct('('), Token::Punct(')')] = tokens {
            return declared(function, self.functions, grammar);
        }
        self.reads_only_catalogs(tokens, grammar)
    }

    fn reads_only_catalogs(self, tokens: &[Token<'_>], grammar: &GrammarProfile) -> bool {
        // A comma can introduce another relation even after a join condition.
        // Expression lists and subqueries have their own FROM state.
        let mut scopes = Vec::new();
        let mut in_from = false;
        let mut read = false;
        for (at, token) in tokens.iter().enumerate() {
            match token {
                Token::Punct('(') => {
                    scopes.push(in_from);
                    in_from = false;
                }
                Token::Punct(')') => {
                    let Some(outer) = scopes.pop() else { return false };
                    in_from = outer;
                }
                Token::Punct(',') if in_from => {
                    if !self.matches_source(tokens, at + 1, grammar) {
                        return false;
                    }
                }
                Token::Word(word) => {
                    if ["from", "join", "straight_join", "apply"]
                        .iter()
                        .any(|keyword| word.eq_ignore_ascii_case(keyword))
                    {
                        if !self.matches_source(tokens, at + 1, grammar) {
                            return false;
                        }
                        read = true;
                        in_from = true;
                    } else if [
                        "select",
                        "where",
                        "group",
                        "having",
                        "order",
                        "window",
                        "limit",
                        "offset",
                        "union",
                        "except",
                        "intersect",
                    ]
                    .iter()
                    .any(|keyword| word.eq_ignore_ascii_case(keyword))
                    {
                        in_from = false;
                    } else if ["into", "insert", "update", "delete", "merge", "with"]
                        .iter()
                        .any(|keyword| word.eq_ignore_ascii_case(keyword))
                    {
                        return false;
                    }
                }
                _ => {}
            }
        }
        read && scopes.is_empty()
    }

    fn matches_source(self, tokens: &[Token<'_>], mut start: usize, grammar: &GrammarProfile) -> bool {
        if word(tokens, start, "only") || word(tokens, start, "lateral") {
            start += 1;
        }
        let Some(end) = name_end(tokens, start) else { return false };
        let call = tokens.get(end) == Some(&Token::Punct('('));
        match &tokens[start..end] {
            [relation] => {
                if call && declared(relation, self.functions, grammar) {
                    return true;
                }
                (!call
                    && (declared(relation, self.relations, grammar)
                        || declared(relation, self.bookkeeping_tables, grammar)))
                    || self.relation_prefixes.iter().any(|prefix| prefixed(relation, prefix, grammar))
            }
            [schema, _, relation] => {
                identifier_without_escapes(relation, grammar).is_some_and(|value| !value.is_empty())
                    && (declared(schema, self.schemas, grammar)
                        || !call && declared(relation, self.bookkeeping_tables, grammar))
            }
            _ => false,
        }
    }
}

fn declared(identifier: &Token<'_>, names: &[&str], grammar: &GrammarProfile) -> bool {
    names.iter().any(|name| !name.is_empty() && catalog_spelling_matches(identifier, name, grammar))
}

fn prefixed(identifier: &Token<'_>, prefix: &str, grammar: &GrammarProfile) -> bool {
    let Some(value) = identifier_without_escapes(identifier, grammar) else { return false };
    if prefix.is_empty() || value.len() <= prefix.len() {
        return false;
    }
    if grammar.catalog_identifier_case_may_be_ambiguous
        || (grammar.lowercase_bare_catalog_identifiers && matches!(identifier, Token::Word(_)))
    {
        value.get(..prefix.len()).is_some_and(|part| part.eq_ignore_ascii_case(prefix))
    } else {
        value.starts_with(prefix)
    }
}
