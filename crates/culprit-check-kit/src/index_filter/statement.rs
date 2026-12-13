//! Match only complete column and value operands of an equality. Identifier boundaries and
//! aliases must agree in the same reading, even when a session's quote mode is unknown.
use culprit_model::dialect::{GrammarProfile, SqlMode};
use culprit_model::sql::{
    lexer::lex_for_grammar,
    scanner::{RawSpan, ScanOptions, scan_spanned},
    table_aliases_for_reading,
};

pub(super) fn every_reading(grammar: &GrammarProfile, text: &str, prove: impl Fn(&Statement<'_>) -> bool) -> bool {
    !grammar.modes.is_empty()
        && grammar.modes.iter().all(|&mode| Statement::read(text, grammar, mode).as_ref().is_some_and(&prove))
}

pub(super) struct Statement<'a> {
    aliases: Vec<(String, String)>,
    terms: Vec<Term<'a>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Term<'a> {
    Name(&'a str),
    Value(&'a str),
    Symbol(&'a str),
    Opaque,
}

impl<'a> Statement<'a> {
    fn read(text: &'a str, grammar: &GrammarProfile, mode: SqlMode) -> Option<Self> {
        let tokens = lex_for_grammar(text, grammar, mode).ok()?;
        let aliases = table_aliases_for_reading(&tokens, grammar);
        let terms = terms(text, grammar, mode)?;
        Some(Self { aliases, terms })
    }

    fn owns(&self, qualifier: &str, table: &str) -> bool {
        let mut owners = self.aliases.iter().filter(|(alias, _)| alias.eq_ignore_ascii_case(qualifier)).peekable();
        if owners.peek().is_none() {
            return qualifier.eq_ignore_ascii_case(table);
        }
        owners.all(|(_, name)| name.rsplit('.').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case(table)))
    }

    pub(super) fn compared_to(&self, table: &str, column: &str, wanted: impl Fn(&str) -> bool) -> bool {
        self.terms.iter().enumerate().any(|(at, term)| {
            if !matches!(term, Term::Name(name) if name.eq_ignore_ascii_case(column)) {
                return false;
            }
            let mut before = &self.terms[..at];
            let after = &self.terms[at + 1..];
            if let [prefix @ .., Term::Symbol(".")] = before {
                let Some((Term::Name(qualifier), prefix)) = prefix.split_last() else { return false };
                if !self.owns(qualifier, table) {
                    return false;
                }
                before = prefix;
                while let [earlier @ .., Term::Name(_), Term::Symbol(".")] = before {
                    before = earlier;
                }
            }
            match (before, after) {
                (_, [Term::Symbol("="), rhs @ ..]) => operand(rhs.iter().copied(), "(").is_some_and(&wanted),
                ([lhs @ .., Term::Symbol("=")], _) if !after.starts_with(&[Term::Symbol(".")]) => {
                    operand(lhs.iter().rev().copied(), ")").is_some_and(&wanted)
                }
                _ => false,
            }
        })
    }
}

/// Parentheses can wrap the single value. A prefix of a larger expression cannot prove a match.
fn operand<'a>(mut terms: impl Iterator<Item = Term<'a>>, paren: &str) -> Option<&'a str> {
    let Term::Value(value) = terms.find(|term| *term != Term::Symbol(paren))? else { return None };
    match terms.next() {
        None | Some(Term::Name(_) | Term::Symbol("(" | ")" | "," | ";")) => Some(value),
        _ => None,
    }
}

fn terms<'a>(text: &'a str, grammar: &GrammarProfile, mode: SqlMode) -> Option<Vec<Term<'a>>> {
    let mut terms = Vec::new();
    let mut valid = true;
    scan_spanned(text, ScanOptions::for_statement_mode(grammar, mode), |start, end, span| {
        let term = match span {
            RawSpan::Whitespace(_) | RawSpan::LineComment { .. } | RawSpan::BlockComment { closed: true, .. } => {
                return true;
            }
            RawSpan::Word(name) | RawSpan::QuotedIdentifier { body: name, closed: true, .. } => Term::Name(name),
            RawSpan::Number(value) => {
                let signed =
                    matches!(terms.last(), Some(Term::Symbol("-" | "+"))) && text[..start].ends_with(['-', '+']);
                if signed {
                    terms.pop();
                    Term::Value(&text[start - 1..end])
                } else {
                    Term::Value(value)
                }
            }
            RawSpan::Marker(raw)
            | RawSpan::Placeholder(raw)
            | RawSpan::StringLiteral { raw, quote: '\'', closed: true, .. } => Term::Value(raw),
            RawSpan::Punct(raw) => Term::Symbol(raw),
            RawSpan::Semicolon => Term::Symbol(";"),
            RawSpan::DollarString { closed: true, .. }
            | RawSpan::StringLiteral { closed: true, .. }
            | RawSpan::Guid(_) => Term::Opaque,
            RawSpan::BlockComment { closed: false, .. }
            | RawSpan::StringLiteral { closed: false, .. }
            | RawSpan::QuotedIdentifier { closed: false, .. }
            | RawSpan::DollarString { closed: false, .. }
            | RawSpan::OpaqueText(_) => {
                valid = false;
                return false;
            }
        };
        terms.push(term);
        true
    });
    valid.then_some(terms)
}
