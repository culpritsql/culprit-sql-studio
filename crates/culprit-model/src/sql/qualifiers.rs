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
        keywords.iter().any(|kw| word.eq_ignore_ascii_case(kw))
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

#[derive(Clone, Copy)]
struct ChainItem {
    start: usize,
    end: usize,
    is_ellipsis: bool,
    is_invalid_quoted: bool,
    is_number: bool,
}
impl ChainItem {
    fn from_tok(tok: Tok<'_>) -> Self {
        Self {
            start: tok.start,
            end: tok.end,
            is_ellipsis: matches!(tok.kind, TokKind::EllipsisPart),
            is_invalid_quoted: matches!(tok.kind, TokKind::InvalidQuotedIdent),
            is_number: matches!(tok.kind, TokKind::NumberPart),
        }
    }
    fn becomes_ellipsis(self, in_dotted_chain: bool) -> bool {
        self.is_invalid_quoted || (in_dotted_chain && self.is_number)
    }
}

pub(crate) fn apply_qualifier_edits(text: &str, edits: &[(usize, usize, &'static str)]) -> Option<String> {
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

pub(crate) fn qualifier_edits(
    expr: &str,
    tokens: &[Tok<'_>],
    grammar: &GrammarProfile,
    keep_parts: usize,
    position: Position,
) -> Option<Vec<(usize, usize, &'static str)>> {
    let emit_chain_edits = |edits: &mut Vec<(usize, usize, &'static str)>,
                            parts: &[ChainItem],
                            max_keep: usize,
                            after_last_empty: Option<usize>,
                            star_start: Option<usize>,
                            drop_to_star: Option<usize>| {
        if let Some(star) = drop_to_star {
            edits.push((parts[0].start, star, "…."));
            return;
        }
        let in_dotted_chain = parts.len() >= 2 || star_start.is_some();
        let leading_ellipses = parts.iter().take_while(|p| p.is_ellipsis).count();
        let base = after_last_empty.unwrap_or(leading_ellipses);
        let mut keep_from_idx = if parts.len() - base > max_keep { parts.len() - max_keep } else { base };
        if keep_from_idx > 0 || parts[0].becomes_ellipsis(in_dotted_chain) {
            while keep_from_idx < parts.len()
                && (parts[keep_from_idx].is_ellipsis || parts[keep_from_idx].becomes_ellipsis(in_dotted_chain))
            {
                keep_from_idx += 1;
            }
        }

        if keep_from_idx == parts.len() {
            if let Some(star) = star_start {
                let already_canonical = parts.len() == 1
                    && parts[0].is_ellipsis
                    && after_last_empty.is_none()
                    && expr.get(parts[0].start..star) == Some("….");
                if !already_canonical {
                    edits.push((parts[0].start, star, "…."));
                }
            } else {
                let already_canonical = parts.len() == 1 && parts[0].is_ellipsis;
                if !already_canonical {
                    edits.push((parts[0].start, parts[parts.len() - 1].end, "…"));
                }
            }
            return;
        }

        if keep_from_idx > 0 {
            let keep_start = parts[keep_from_idx].start;
            let already_canonical = keep_from_idx == 1
                && parts[0].is_ellipsis
                && after_last_empty.is_none()
                && expr.get(parts[0].start..keep_start) == Some("….");
            if !already_canonical {
                edits.push((parts[0].start, keep_start, "…."));
            }
        }
        for part in &parts[keep_from_idx..] {
            if part.becomes_ellipsis(in_dotted_chain) {
                edits.push((part.start, part.end, "…"));
            }
        }
    };

    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    enum ParenKind {
        #[default]
        Normal,
        FromGroup,
        CastBeforeAs,
        CastAfterAs,
    }
    #[derive(Clone, Copy, Default)]
    struct ParenFrame {
        kind: ParenKind,
        in_relation_list: bool,
        expect_relation: bool,
        definition: Option<DefinitionKind>,
    }

    let is_chain_tok = |kind: TokKind<'_>| {
        matches!(
            kind,
            TokKind::Word(_)
                | TokKind::ChainPart
                | TokKind::NumberPart
                | TokKind::EllipsisPart
                | TokKind::InvalidQuotedIdent
        )
    };

    let mut stack = vec![ParenFrame { expect_relation: position == Position::Relation, ..Default::default() }];
    let mut expect_cast_lparen = false;
    let mut expect_type = false;
    let mut edits: Vec<(usize, usize, &'static str)> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = tokens[i];
        match tok.kind {
            TokKind::Definition { kind, drop_list } => {
                let frame = stack.last_mut().expect("non-empty stack");
                frame.definition = Some(kind);
                frame.in_relation_list = drop_list;
                frame.expect_relation = true;
                expect_type = false;
                expect_cast_lparen = false;
                i += 1;
            }
            TokKind::Unclassifiable => {
                let adj_dot = (i > 0 && matches!(tokens[i - 1].kind, TokKind::Dot))
                    || tokens.get(i + 1).is_some_and(|t| matches!(t.kind, TokKind::Dot));
                if adj_dot {
                    return None;
                }
                stack.last_mut().expect("non-empty stack").expect_relation = false;
                expect_cast_lparen = false;
                expect_type = false;
                i += 1;
            }
            TokKind::Dot => {
                // Only valid unattached dot is composite field access right after `)` (e.g. `(rec).field`).
                let after_rparen = i > 0 && matches!(tokens[i - 1].kind, TokKind::RParen);
                if !after_rparen {
                    return None;
                }
                let mut dots = 0usize;
                let mut k = i;
                while k < tokens.len() && matches!(tokens[k].kind, TokKind::Dot) {
                    dots += 1;
                    k += 1;
                }
                if dots != 1 || k >= tokens.len() || !is_chain_tok(tokens[k].kind) {
                    return None;
                }
                let mut parts: Vec<ChainItem> = vec![ChainItem::from_tok(tokens[k])];
                k += 1;
                while k < tokens.len() && matches!(tokens[k].kind, TokKind::Dot) {
                    let mut mid_dots = 0usize;
                    while k < tokens.len() && matches!(tokens[k].kind, TokKind::Dot) {
                        mid_dots += 1;
                        k += 1;
                    }
                    if mid_dots != 1 || k >= tokens.len() || !is_chain_tok(tokens[k].kind) {
                        return None;
                    }
                    parts.push(ChainItem::from_tok(tokens[k]));
                    k += 1;
                }
                emit_chain_edits(&mut edits, &parts, keep_parts, None, None, None);
                stack.last_mut().expect("non-empty stack").expect_relation = false;
                expect_cast_lparen = false;
                expect_type = false;
                i = k;
            }
            TokKind::Word(w) if !tokens.get(i + 1).is_some_and(|t| matches!(t.kind, TokKind::Dot)) => {
                let frame = stack.last_mut().expect("non-empty stack");
                if !frame.expect_relation
                    && !expect_type
                    && (w.eq_ignore_ascii_case("CAST")
                        || w.eq_ignore_ascii_case("TRY_CAST")
                        || w.eq_ignore_ascii_case("SAFE_CAST"))
                {
                    expect_cast_lparen = true;
                    i += 1;
                    continue;
                }
                if frame.kind == ParenKind::CastBeforeAs && w.eq_ignore_ascii_case("AS") {
                    frame.kind = ParenKind::CastAfterAs;
                    expect_type = true;
                    expect_cast_lparen = false;
                    i += 1;
                    continue;
                }
                if w.eq_ignore_ascii_case("FROM")
                    || w.eq_ignore_ascii_case("JOIN")
                    || w.eq_ignore_ascii_case("STRAIGHT_JOIN")
                    || w.eq_ignore_ascii_case("UPDATE")
                {
                    frame.in_relation_list = true;
                    frame.expect_relation = true;
                    expect_type = false;
                    expect_cast_lparen = false;
                    i += 1;
                    continue;
                }
                let next_is_lparen = tokens.get(i + 1).is_some_and(|t| matches!(t.kind, TokKind::LParen));
                let optional_preposition = position == Position::Statement
                    && !next_is_lparen
                    && ["INSERT", "REPLACE", "DELETE", "MERGE"].iter().any(|lead| w.eq_ignore_ascii_case(lead));
                // ON introduces a table in an index definition, and a predicate in a JOIN.
                let definition_source = frame.definition.is_some_and(|kind| kind.introduces_source(w));
                if optional_preposition
                    || definition_source
                    || w.eq_ignore_ascii_case("INTO")
                    || w.eq_ignore_ascii_case("TABLE")
                    || w.eq_ignore_ascii_case("REFERENCES")
                {
                    frame.expect_relation = true;
                    expect_type = false;
                    expect_cast_lparen = false;
                    i += 1;
                    continue;
                }
                if frame.expect_relation && RELATION_MODIFIERS.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
                    expect_type = false;
                    expect_cast_lparen = false;
                    i += 1;
                    continue;
                }
                if w.eq_ignore_ascii_case("USING") {
                    // `USING (` is a join column list; `USING` followed by anything else is a
                    // relation position (`DELETE ... USING rel`, `MERGE ... USING rel`) (R46b-M1).
                    if next_is_lparen {
                        frame.expect_relation = false;
                    } else {
                        frame.in_relation_list = true;
                        frame.expect_relation = true;
                    }
                    expect_type = false;
                    expect_cast_lparen = false;
                    i += 1;
                    continue;
                }
                if CLAUSE_TERMINATORS.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
                    frame.definition = None;
                    frame.in_relation_list = false;
                    frame.expect_relation = false;
                    expect_type = false;
                    expect_cast_lparen = false;
                    i += 1;
                    continue;
                }
                // Standalone 1-part identifier/word consumes single-shot relation/type expectations.
                frame.expect_relation = false;
                expect_type = false;
                expect_cast_lparen = false;
                i += 1;
            }
            TokKind::Word(_)
            | TokKind::ChainPart
            | TokKind::NumberPart
            | TokKind::EllipsisPart
            | TokKind::InvalidQuotedIdent => {
                let mut parts: Vec<ChainItem> = vec![ChainItem::from_tok(tok)];
                let mut after_last_empty: Option<usize> = None;
                let mut star_start: Option<usize> = None;
                let mut drop_to_star: Option<usize> = None;
                let mut k = i + 1;
                while k < tokens.len() && matches!(tokens[k].kind, TokKind::Dot) {
                    let mut dots = 0usize;
                    while k < tokens.len() && matches!(tokens[k].kind, TokKind::Dot) {
                        dots += 1;
                        k += 1;
                    }
                    if k < tokens.len() && is_chain_tok(tokens[k].kind) {
                        if dots > 1 {
                            after_last_empty = Some(parts.len());
                        }
                        parts.push(ChainItem::from_tok(tokens[k]));
                        k += 1;
                    } else if k < tokens.len() && matches!(tokens[k].kind, TokKind::Star) {
                        if dots > 1 {
                            drop_to_star = Some(tokens[k].start);
                        } else {
                            star_start = Some(tokens[k].start);
                        }
                        k += 1;
                        break;
                    } else {
                        // Dangling `.` / `..` or unclassifiable token immediately after `.`.
                        return None;
                    }
                }
                let next_is_lparen = star_start.is_none()
                    && drop_to_star.is_none()
                    && k < tokens.len()
                    && matches!(tokens[k].kind, TokKind::LParen);
                // Any number of closing parens immediately before `.` is composite field access (R46b-M2 item 3).
                let next_is_rparen_dot = star_start.is_none() && drop_to_star.is_none() && {
                    let mut m = k;
                    while m < tokens.len() && matches!(tokens[m].kind, TokKind::RParen) {
                        m += 1;
                    }
                    m > k && m < tokens.len() && matches!(tokens[m].kind, TokKind::Dot)
                };
                let frame = stack.last_mut().expect("non-empty stack");
                let in_relation_pos = frame.expect_relation;
                let in_type_pos = expect_type;
                frame.expect_relation = false;
                expect_type = false;
                expect_cast_lparen = false;

                let relation =
                    in_relation_pos || in_type_pos || next_is_lparen || star_start.is_some() || next_is_rparen_dot;
                let builtin = keep_parts == 1
                    && parts.len() == 2
                    && after_last_empty.is_none()
                    && builtin_qualifier(grammar, &expr[parts[0].start..parts[0].end]);
                // A wildcard or skipped part in a statement does not prove a schema-qualified column.
                let max_keep = if builtin {
                    2
                } else if position == Position::Statement && (after_last_empty.is_some() || star_start.is_some()) {
                    1
                } else if relation {
                    keep_parts
                } else {
                    keep_parts.saturating_add(1)
                };
                emit_chain_edits(&mut edits, &parts, max_keep, after_last_empty, star_start, drop_to_star);
                i = k;
            }
            TokKind::DoubleColon => {
                expect_type = true;
                expect_cast_lparen = false;
                i += 1;
            }
            TokKind::LParen => {
                if stack.len() > crate::sql::MAX_REDACT_PAREN_DEPTH {
                    return None;
                }
                let frame = stack.last_mut().expect("non-empty stack");
                // A DML TOP expression is separate from the target following its closing parenthesis.
                let top = i > 0 && matches!(tokens[i - 1].kind, TokKind::Word(w) if w.eq_ignore_ascii_case("TOP"));
                let next_frame = if expect_cast_lparen {
                    ParenFrame { kind: ParenKind::CastBeforeAs, ..Default::default() }
                } else if frame.expect_relation && !top {
                    frame.expect_relation = false;
                    ParenFrame {
                        kind: ParenKind::FromGroup,
                        in_relation_list: true,
                        expect_relation: true,
                        ..Default::default()
                    }
                } else {
                    // CREATE TABLE t (LIKE other INCLUDING ALL) introduces a table, not a pattern.
                    ParenFrame {
                        definition: frame.definition.filter(|kind| *kind == DefinitionKind::Table),
                        ..Default::default()
                    }
                };
                stack.push(next_frame);
                expect_cast_lparen = false;
                expect_type = false;
                i += 1;
            }
            TokKind::RParen => {
                if stack.len() > 1 {
                    stack.pop();
                }
                expect_cast_lparen = false;
                expect_type = false;
                i += 1;
            }
            TokKind::Comma => {
                let frame = stack.last_mut().expect("non-empty stack");
                frame.expect_relation = frame.in_relation_list;
                expect_cast_lparen = false;
                expect_type = false;
                i += 1;
            }
            TokKind::Semicolon => {
                let frame = stack.last_mut().expect("non-empty stack");
                frame.definition = None;
                frame.in_relation_list = false;
                frame.expect_relation = false;
                expect_cast_lparen = false;
                expect_type = false;
                i += 1;
            }
            TokKind::Star | TokKind::Other => {
                stack.last_mut().expect("non-empty stack").expect_relation = false;
                expect_cast_lparen = false;
                expect_type = false;
                i += 1;
            }
        }
    }

    Some(edits)
}
