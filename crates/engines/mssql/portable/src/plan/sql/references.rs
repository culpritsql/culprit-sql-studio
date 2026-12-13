use super::{Token, readings_for_grammar};

const MAX_RELATIONAL_REFERENCES: usize = 64;
const MAX_RELATIONAL_SQL_BYTES: usize = 64 * 1024;

mod apply;
mod cte;
mod derived;
mod expressions;
mod hints;
mod options;
pub(crate) use hints::statement_hints;
mod projection;
mod table_hints;

/// An original SQL reference, retaining spelling and case. A named relation is not proof of its resolved object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MssqlRelationName {
    Parameter(String),
    Named(Vec<String>),
}

/// One relation in a closed top-level SELECT. Native callers must independently match every Object and its scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MssqlRelationReference {
    pub name: MssqlRelationName,
    pub alias: Option<String>,
}

/// Recognize a deliberately small SELECT/JOIN grammar, with agreement under every supported lexical mode.
/// Only bounded grouping, known built-ins, closed passthroughs and one direct-column CROSS APPLY are admitted.
/// A closed terminal OPTION may contain only the admitted relation-neutral execution hints.
/// Only explicit supported join/locking hints are consumed; other nested statements, unknown functions,
/// rowset-changing APPLY, implicit joins and unknown hints are not resolved.
/// Multiple relations require distinct explicit aliases. Nothing here infers variable kind or default schema.
pub fn mssql_relational_references(text: &str) -> Option<Vec<MssqlRelationReference>> {
    Some(inventory(text, options::TextForm::Original)?.relations)
}

/// Structural replay of redacted SQL. This establishes no original kind or hint meaning: a caller must validate
/// the original native proof and compare its complete binding set before retaining any positive classification.
pub fn mssql_redacted_relational_references(text: &str) -> Option<Vec<MssqlRelationReference>> {
    Some(inventory(text, options::TextForm::Redacted)?.relations)
}

/// Only a complete, unambiguous original statement can establish an explicit table hint.
/// Redacted text and indirect common table expressions cannot identify the original hinted object.
pub fn mssql_retained_lock_relations(text: &str) -> Option<Vec<MssqlRelationName>> {
    Some(inventory(text, options::TextForm::Original)?.retained_locks)
}

#[derive(PartialEq, Eq)]
struct Inventory {
    relations: Vec<MssqlRelationReference>,
    retained_locks: Vec<MssqlRelationName>,
}

fn inventory(text: &str, form: options::TextForm) -> Option<Inventory> {
    if text.len() > MAX_RELATIONAL_SQL_BYTES {
        return None;
    }
    let readings = readings_for_grammar(text, crate::filter_grammar()).ok()?;
    let mut candidates = readings
        .iter()
        .map(|tokens| options::statement(text, tokens, form).and_then(|scope| references(scope.text, scope.tokens)));
    let first = candidates.next()??;
    candidates.all(|candidate| candidate.as_ref() == Some(&first)).then_some(first)
}

fn references(text: &str, tokens: &[Token<'_>]) -> Option<Inventory> {
    let start = tokens.iter().take_while(|token| matches!(token, Token::Semicolon(_))).count();
    let end = tokens.iter().rposition(|token| !matches!(token, Token::Semicolon(_)))? + 1;
    let tokens = &tokens[start..end];
    let (tokens, mut cte) = if word(tokens.first(), "WITH") {
        let (cte, start) = cte::CteRelation::read(tokens)?;
        (&tokens[start..], Some(cte))
    } else {
        (tokens, None)
    };
    if !word(tokens.first(), "SELECT") {
        return None;
    }
    let at = tokens.iter().position(|token| word(Some(token), "FROM"))?;
    let mut at = at + 1;
    let input_start = at;
    let mut derived = None;
    let mut applied = None;
    let mut table_hints = table_hints::TableHints::default();
    let mut relations = vec![input(text, tokens, &mut at, &mut derived, &mut cte, &mut table_hints)?];
    while at < tokens.len() && !tail_clause(&tokens[at]) {
        if apply::starts(tokens, at) {
            if derived.is_some() || cte.is_some() || relations.len() != 1 || !word(tokens.get(input_start + 1), "AS") {
                return None;
            }
            applied = Some(apply::AppliedProjection::read(tokens, &mut at, &relations[0])?);
            if at < tokens.len() && !tail_clause(&tokens[at]) {
                return None;
            }
            break;
        }
        let predicate = join(tokens, &mut at)?;
        if relations.len() == MAX_RELATIONAL_REFERENCES {
            return None;
        }
        relations.push(input(text, tokens, &mut at, &mut derived, &mut cte, &mut table_hints)?);
        if predicate {
            if !word(tokens.get(at), "ON") {
                return None;
            }
            at += 1;
            let start = at;
            at = predicate_end(tokens, at)?;
            if at == start {
                return None;
            }
        }
    }
    if tokens[at..].iter().any(|token| join_start(token) || word(Some(token), "ON")) {
        return None;
    }
    let scope_aliases = derived
        .iter()
        .map(|scope| scope.alias())
        .chain(applied.iter().map(|scope| scope.alias()))
        .chain(cte.iter().flat_map(|scope| scope.aliases()));
    if !closed_scope(tokens, derived.as_ref(), applied.as_ref(), &table_hints.ranges)
        || !distinct_aliases(&relations, scope_aliases)
        || cte.as_ref().is_some_and(|scope| !scope.is_bound(&relations))
    {
        return None;
    }
    let retained_locks = if cte.is_some() { Vec::new() } else { table_hints.retained };
    Some(Inventory { relations, retained_locks })
}

fn input(
    text: &str,
    tokens: &[Token<'_>],
    at: &mut usize,
    derived: &mut Option<derived::DerivedRelation>,
    cte: &mut Option<cte::CteRelation>,
    table_hints: &mut table_hints::TableHints,
) -> Option<MssqlRelationReference> {
    if tokens.get(*at) != Some(&Token::Punct('(')) {
        let start = *at;
        let reference = relation(tokens, at)?;
        if word(tokens.get(*at), "WITH") {
            table_hints.read(text, tokens, at, &reference.name)?;
        }
        return match cte {
            Some(scope) => scope.resolve(reference, word(tokens.get(start + 1), "AS")),
            None => Some(reference),
        };
    }
    if derived.is_some() || cte.is_some() {
        return None;
    }
    let (reference, scope) = derived::DerivedRelation::read(tokens, at)?;
    *derived = Some(scope);
    Some(reference)
}

fn closed_scope(
    tokens: &[Token<'_>],
    derived: Option<&derived::DerivedRelation>,
    applied: Option<&apply::AppliedProjection>,
    table_hints: &[std::ops::Range<usize>],
) -> bool {
    // Only fully parsed closed scopes may be excluded. Other nested SELECTs still fail the outer grammar.
    let outer;
    let tokens = if derived.is_some() || applied.is_some() || !table_hints.is_empty() {
        outer = tokens
            .iter()
            .enumerate()
            .filter(|(at, _)| {
                !derived.is_some_and(|scope| scope.contains(*at))
                    && !applied.is_some_and(|scope| scope.contains(*at))
                    && !table_hints.iter().any(|scope| scope.contains(at))
            })
            .map(|(_, token)| *token)
            .collect::<Vec<_>>();
        outer.as_slice()
    } else {
        tokens
    };
    !tokens.iter().skip(1).any(unsupported)
        && expressions::closed(tokens)
        && tokens.iter().filter(|token| word(Some(token), "FROM")).count() == 1
}

fn distinct_aliases<'a>(relations: &'a [MssqlRelationReference], scope_aliases: impl Iterator<Item = &'a str>) -> bool {
    let mut scope_aliases = scope_aliases.peekable();
    if relations.len() == 1 && scope_aliases.peek().is_none() {
        return true;
    }
    let mut aliases: Vec<&str> = Vec::new();
    for alias in relations.iter().map(|relation| relation.alias.as_deref()).chain(scope_aliases.map(Some)) {
        let Some(alias) = alias else { return false };
        if aliases.iter().any(|previous| alias.eq_ignore_ascii_case(previous)) {
            return false;
        }
        aliases.push(alias);
    }
    true
}

fn relation(tokens: &[Token<'_>], at: &mut usize) -> Option<MssqlRelationReference> {
    let name = match tokens.get(*at)? {
        Token::Word(name) if name.starts_with('@') && !name.starts_with("@@") && name.len() > 1 => {
            *at += 1;
            MssqlRelationName::Parameter((*name).into())
        }
        _ => {
            let mut parts = vec![identifier(tokens.get(*at)?)?];
            *at += 1;
            while tokens.get(*at) == Some(&Token::Punct('.')) {
                *at += 1;
                parts.push(identifier(tokens.get(*at)?)?);
                *at += 1;
                if parts.len() > 3 {
                    return None;
                }
            }
            MssqlRelationName::Named(parts)
        }
    };
    let alias = if word(tokens.get(*at), "AS") {
        *at += 1;
        let alias = identifier(tokens.get(*at)?)?;
        *at += 1;
        Some(alias)
    } else if let Some(alias) = tokens.get(*at).and_then(identifier) {
        *at += 1;
        Some(alias)
    } else {
        None
    };
    Some(MssqlRelationReference { name, alias })
}

fn identifier(token: &Token<'_>) -> Option<String> {
    match token {
        Token::Word(name) if !name.starts_with('@') && !reserved(name) => Some((*name).into()),
        Token::Quoted(name, delimiter) => {
            let close = char::from(*delimiter);
            let open = if *delimiter == b']' { '[' } else { close };
            Some(culprit_model::sql::lexer::clean_identifier(&format!("{open}{name}{close}")))
                .filter(|name| !name.is_empty())
        }
        _ => None,
    }
}

fn join(tokens: &[Token<'_>], at: &mut usize) -> Option<bool> {
    let cross = word(tokens.get(*at), "CROSS");
    let no_loop = ["RIGHT", "FULL"].iter().any(|value| word(tokens.get(*at), value));
    if ["INNER", "LEFT", "RIGHT", "FULL", "CROSS"].iter().any(|value| word(tokens.get(*at), value)) {
        let outer = ["LEFT", "RIGHT", "FULL"].iter().any(|value| word(tokens.get(*at), value));
        *at += 1;
        if outer && word(tokens.get(*at), "OUTER") {
            *at += 1;
        }
    }
    if ["HASH", "LOOP", "MERGE"].iter().any(|value| word(tokens.get(*at), value)) {
        if cross || no_loop && word(tokens.get(*at), "LOOP") {
            return None;
        }
        *at += 1;
    }
    if !word(tokens.get(*at), "JOIN") {
        return None;
    }
    *at += 1;
    Some(!cross)
}

fn unsupported(token: &Token<'_>) -> bool {
    matches!(token, Token::Semicolon(_))
        || [
            "SELECT",
            "WITH",
            "APPLY",
            "UNION",
            "EXCEPT",
            "INTERSECT",
            "INTO",
            "FOR",
            "PIVOT",
            "UNPIVOT",
            "TABLESAMPLE",
            "OPTION",
        ]
        .iter()
        .any(|value| word(Some(token), value))
}

fn predicate_end(tokens: &[Token<'_>], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (at, token) in tokens.iter().enumerate().skip(start) {
        if depth == 0 {
            if join_start(token)
                || tail_clause(token)
                || ["HASH", "LOOP", "MERGE"].iter().any(|value| word(Some(token), value))
                    && word(tokens.get(at + 1), "JOIN")
            {
                return Some(at);
            }
            if *token == Token::Punct(',') || word(Some(token), "ON") {
                return None;
            }
        }
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    (depth == 0).then_some(tokens.len())
}

fn reserved(name: &str) -> bool {
    [
        "FROM", "AS", "ON", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "OUTER", "APPLY", "WHERE", "GROUP",
        "HAVING", "ORDER", "OFFSET", "FETCH", "WITH", "HASH", "LOOP", "MERGE",
    ]
    .iter()
    .any(|value| name.eq_ignore_ascii_case(value))
}

fn join_start(token: &Token<'_>) -> bool {
    ["JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS"].iter().any(|value| word(Some(token), value))
}

fn tail_clause(token: &Token<'_>) -> bool {
    ["WHERE", "GROUP", "HAVING", "ORDER", "OFFSET", "FETCH"].iter().any(|value| word(Some(token), value))
}

fn word(token: Option<&Token<'_>>, expected: &str) -> bool {
    matches!(token, Some(Token::Word(actual)) if actual.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests;
