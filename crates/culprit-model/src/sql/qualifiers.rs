//! One position rule for the statement, expression and native plan redactors.
//! Tokens keep offsets into their own buffer. Never interpret a literal as an identifier.

use crate::GrammarProfile;

const RELATION_MODIFIERS: &[&str] = &[
    "ONLY",
    "LATERAL",
    "NATURAL",
    "LEFT",
    "RIGHT",
    "FULL",
    "INNER",
    "OUTER",
    "CROSS",
    "SEMI",
    "ANTI",
    "ANY",
    "ALL",
    "ASOF",
    "GLOBAL",
    "CONCURRENTLY",
    "IF",
    "NOT",
    "EXISTS",
    "LOW_PRIORITY",
    "HIGH_PRIORITY",
    "DELAYED",
    "IGNORE",
    "OR",
    "ROLLBACK",
    "ABORT",
    "FAIL",
    "TOP",
    "PERCENT",
];
pub(crate) const CLAUSE_TERMINATORS: &[&str] = &[
    "WHERE",
    "GROUP",
    "HAVING",
    "ORDER",
    "LIMIT",
    "OFFSET",
    "FETCH",
    "WINDOW",
    "SET",
    "VALUES",
    "SELECT",
    "WITH",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "RETURNING",
    "FOR",
    "QUALIFY",
    "SETTINGS",
    "FORMAT",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DefinitionKind {
    Table,
    Index,
    View,
    MaterializedView,
    Sequence,
}

impl DefinitionKind {
    fn introduces_source(self, word: &str) -> bool {
        let keywords: &[&str] = match self {
            Self::Table => &["LIKE", "AS", "OF", "TO", "RENAME"],
            Self::MaterializedView => &["TO"],
            Self::Index => &["ON"],
            Self::View | Self::Sequence => &[],
        };
        keyword(word, keywords)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokKind<'a> {
    Word(&'a str),
    /// The statement classifier has already admitted a schema object definition.
    Definition {
        kind: DefinitionKind,
        drop_list: bool,
    },
    ChainPart,
    NumberPart,
    EllipsisPart,
    InvalidQuotedIdent,
    Dot,
    DoubleColon,
    LParen,
    RParen,
    Comma,
    Star,
    Semicolon,
    Other,
    Unclassifiable,
}
#[derive(Clone, Copy)]
pub(crate) struct Tok<'a> {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) kind: TokKind<'a>,
}

mod chain;

pub(crate) type QualifierEdit = (usize, usize, &'static str);

impl TokKind<'_> {
    pub(crate) fn punctuation(text: &str) -> Self {
        match text {
            "::" => Self::DoubleColon,
            "(" => Self::LParen,
            ")" => Self::RParen,
            "," => Self::Comma,
            "*" => Self::Star,
            ";" => Self::Semicolon,
            _ => Self::Other,
        }
    }

    pub(crate) fn is_name_part(self) -> bool {
        matches!(
            self,
            Self::Word(_) | Self::ChainPart | Self::NumberPart | Self::EllipsisPart | Self::InvalidQuotedIdent
        )
    }
}

pub(crate) fn apply_qualifier_edits(text: &str, edits: &[QualifierEdit]) -> Option<String> {
    let mut out = String::with_capacity(text.len() + edits.len() * 4);
    let mut cursor = 0usize;
    for &(start, end, replacement) in edits {
        if start < cursor || end > text.len() || start > end {
            return None;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    Statement,
    Expression,
    Relation,
}

pub(crate) fn relation_parts(grammar: &GrammarProfile) -> usize {
    if grammar.two_part_relation_leads_with_database { 1 } else { 2 }
}

/// Built-in catalog aliases are grammar declarations, never data-derived exceptions.
fn builtin_qualifier(grammar: &GrammarProfile, token: &str) -> bool {
    let name = token.trim_matches(['"', '`', '[', ']']);
    grammar.redact_two_part_builtin_qualifiers.iter().any(|q| q.eq_ignore_ascii_case(name))
}

/// A cast or type marker is consumed by the next token, even at a parenthesis boundary.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Expected {
    #[default]
    Ordinary,
    CastParenthesis,
    Type,
}

/// The surrounding statement resumes its own relation list when a subexpression closes.
#[derive(Default)]
struct Frame {
    awaiting_cast_as: bool,
    in_relation_list: bool,
    expect_relation: bool,
    definition: Option<DefinitionKind>,
}

fn keyword(word: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|candidate| word.eq_ignore_ascii_case(candidate))
}

impl Frame {
    fn open_group(&mut self, pending: Expected, previous: Option<TokKind<'_>>) -> Self {
        if pending == Expected::CastParenthesis {
            return Self { awaiting_cast_as: true, ..Self::default() };
        }
        // TOP (count) leaves the following DML target in relation position.
        let top = matches!(previous, Some(TokKind::Word(word)) if word.eq_ignore_ascii_case("TOP"));
        if self.expect_relation && !top {
            self.expect_relation = false;
            return Self { in_relation_list: true, expect_relation: true, ..Self::default() };
        }
        // CREATE TABLE t (LIKE other INCLUDING ALL) introduces a table.
        Self { definition: self.definition.filter(|kind| *kind == DefinitionKind::Table), ..Self::default() }
    }

    fn finish_clause(&mut self) {
        self.definition = None;
        self.in_relation_list = false;
        self.expect_relation = false;
    }

    fn word(&mut self, word: &str, position: Position, followed_by_paren: bool, pending: Expected) -> Expected {
        if !self.expect_relation && pending != Expected::Type && keyword(word, &["CAST", "TRY_CAST", "SAFE_CAST"]) {
            return Expected::CastParenthesis;
        }
        if self.awaiting_cast_as && word.eq_ignore_ascii_case("AS") {
            self.awaiting_cast_as = false;
            return Expected::Type;
        }

        // INSERT without INTO and DELETE without FROM can still introduce a target.
        let direct_target = position == Position::Statement
            && !followed_by_paren
            && keyword(word, &["INSERT", "REPLACE", "DELETE", "MERGE"]);
        // ON introduces a table in an index definition, and a predicate in a JOIN.
        let definition_source = self.definition.is_some_and(|kind| kind.introduces_source(word));
        if keyword(word, &["FROM", "JOIN", "STRAIGHT_JOIN", "UPDATE"]) {
            self.in_relation_list = true;
            self.expect_relation = true;
        } else if direct_target || definition_source || keyword(word, &["INTO", "TABLE", "REFERENCES"]) {
            self.expect_relation = true;
        } else if self.expect_relation && keyword(word, RELATION_MODIFIERS) {
            return Expected::Ordinary;
        } else if word.eq_ignore_ascii_case("USING") {
            // USING (columns) is a join list, while DELETE and MERGE can name a relation.
            self.expect_relation = !followed_by_paren;
            self.in_relation_list |= self.expect_relation;
        } else if keyword(word, CLAUSE_TERMINATORS) {
            self.finish_clause();
        } else {
            self.expect_relation = false;
        }
        Expected::Ordinary
    }
}

struct QualifierPolicy<'a> {
    text: &'a str,
    grammar: &'a GrammarProfile,
    keep_parts: usize,
    position: Position,
}

pub(crate) fn qualifier_edits(
    expr: &str,
    tokens: &[Tok<'_>],
    grammar: &GrammarProfile,
    keep_parts: usize,
    position: Position,
) -> Option<Vec<QualifierEdit>> {
    let policy = QualifierPolicy { text: expr, grammar, keep_parts, position };
    let mut frame = Frame { expect_relation: position == Position::Relation, ..Frame::default() };
    let mut parents = Vec::new();
    let mut pending = Expected::Ordinary;
    let mut edits = Vec::new();
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        let previous = index.checked_sub(1).map(|i| tokens[i].kind);
        let next = tokens.get(index + 1).map(|t| t.kind);
        let expected = std::mem::take(&mut pending);
        match token.kind {
            TokKind::Definition { kind, drop_list } => {
                frame.definition = Some(kind);
                frame.in_relation_list = drop_list;
                frame.expect_relation = true;
            }
            TokKind::Unclassifiable => {
                if previous == Some(TokKind::Dot) || next == Some(TokKind::Dot) {
                    return None;
                }
                frame.expect_relation = false;
            }
            TokKind::Dot => {
                // A standalone dot is valid only in composite field access, e.g. (rec).field.
                if previous != Some(TokKind::RParen) {
                    return None;
                }
                let (chain, end) = chain::NameChain::read(tokens, index + 1)?;
                chain.edit_fields(&policy, &mut edits)?;
                frame.expect_relation = false;
                index = end;
                continue;
            }
            TokKind::Word(word) if next != Some(TokKind::Dot) => {
                pending = frame.word(word, position, next == Some(TokKind::LParen), expected);
            }
            TokKind::Word(_)
            | TokKind::ChainPart
            | TokKind::NumberPart
            | TokKind::EllipsisPart
            | TokKind::InvalidQuotedIdent => {
                let (chain, end) = chain::NameChain::read(tokens, index)?;
                let relation = frame.expect_relation || expected == Expected::Type;
                chain.edit_name(&policy, relation, &tokens[end..], &mut edits);
                frame.expect_relation = false;
                index = end;
                continue;
            }
            TokKind::DoubleColon => pending = Expected::Type,
            TokKind::LParen => {
                if parents.len() >= crate::sql::MAX_REDACT_PAREN_DEPTH {
                    return None;
                }
                let inner = frame.open_group(expected, previous);
                parents.push(std::mem::replace(&mut frame, inner));
            }
            TokKind::RParen => {
                if let Some(parent) = parents.pop() {
                    frame = parent;
                }
            }
            TokKind::Comma => frame.expect_relation = frame.in_relation_list,
            TokKind::Semicolon => frame.finish_clause(),
            TokKind::Star | TokKind::Other => frame.expect_relation = false,
        }
        index += 1;
    }
    Some(edits)
}
