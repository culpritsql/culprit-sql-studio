//! Insert evidence shared by workload checks. Only the statement's own tokens can establish
//! a column assignment, conflict action or number of rows supplied per execution.

use culprit_check_kit::sql_lint::{try_split_statement_spans, try_tokenize, unquote_ident_for_grammar};
use culprit_model::{catalog::IndexStat, dialect::GrammarProfile, sql::main_statement};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Conflict {
    #[default]
    None,
    Skip,
    Update,
    GetOrCreate,
}

enum Columns {
    Implicit,
    Named(Vec<String>),
}

pub(crate) struct Insert {
    columns: Columns,
    pub(crate) values_rows: Option<usize>,
    pub(crate) conflict: Conflict,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum InsertKey<'a> {
    /// An absent or unresolved catalog cannot rule out a repeated key.
    #[default]
    Unknown,
    Assigned(&'a str),
    NotAssigned,
}

impl InsertKey<'_> {
    pub(crate) fn can_repeat(self) -> bool {
        !matches!(self, Self::NotAssigned)
    }
}

impl Insert {
    pub(crate) fn observe(text: &str, grammar: &GrammarProfile) -> Option<Self> {
        let statements = try_split_statement_spans(text, grammar).ok()?;
        let [statement] = statements.as_slice() else { return None };
        let tokens = try_tokenize(main_statement(&statement.statement), grammar).ok()?;
        if !tokens.first()?.eq_ignore_ascii_case("insert") {
            return None;
        }
        let source = tokens.iter().position(|t| {
            ["values", "select", "default", "output", "set"].iter().any(|keyword| t.eq_ignore_ascii_case(keyword))
        })?;
        let columns = named_columns(&tokens[..source], grammar)?;
        let (values_rows, suffix) = if tokens[source].eq_ignore_ascii_case("values") {
            let (count, end) = value_groups(&tokens[source + 1..])?;
            (Some(count), &tokens[source + 1 + end..])
        } else {
            (None, &tokens[source..])
        };
        let conflict = if tokens.get(1).is_some_and(|t| t.eq_ignore_ascii_case("ignore")) {
            Conflict::Skip
        } else {
            conflict_action(suffix, grammar)
        };
        Some(Self { columns, values_rows, conflict })
    }

    /// Prefer the primary key when multiple unique indexes cover the same input.
    pub(crate) fn key<'a>(&self, indexes: impl Iterator<Item = &'a IndexStat>) -> InsertKey<'a> {
        let mut indexes = indexes.peekable();
        if indexes.peek().is_none() {
            return InsertKey::Unknown;
        }
        let selected = indexes
            .filter(|i| (i.is_unique || i.is_primary_key) && !i.is_disabled)
            .filter(|i| match &self.columns {
                Columns::Implicit => true,
                Columns::Named(named) => i.columns.iter().all(|column| {
                    // An expression index may depend on the assigned columns.
                    !column.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
                        || named.iter().any(|n| n.eq_ignore_ascii_case(column))
                }),
            })
            .min_by_key(|i| !i.is_primary_key);
        selected.map_or(InsertKey::NotAssigned, |index| InsertKey::Assigned(&index.name))
    }
}

/// No column list means that the statement supplies the table's implicit column order.
fn named_columns(prefix: &[String], grammar: &GrammarProfile) -> Option<Columns> {
    let Some(open) = prefix.iter().position(|t| t == "(") else { return Some(Columns::Implicit) };
    let (close, list) = prefix[open + 1..].split_last()?;
    if close != ")" {
        return None;
    }
    let columns = list
        .split(|t| t == ",")
        .map(|part| {
            let [column] = part else { return None };
            Some(unquote_ident_for_grammar(column, grammar))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Columns::Named(columns))
}

/// Count only complete top-level VALUES tuples. The tokeniser keeps quoted text intact.
fn value_groups(tokens: &[String]) -> Option<(usize, usize)> {
    let mut at = 0;
    let mut rows = 0;
    loop {
        if tokens.get(at)? != "(" {
            return None;
        }
        at += 1;
        let mut depth = 1;
        while depth > 0 {
            match tokens.get(at)?.as_str() {
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
            at += 1;
        }
        rows += 1;
        if tokens.get(at).is_none_or(|token| token != ",") {
            return Some((rows, at));
        }
        at += 1;
    }
}

fn conflict_action(tokens: &[String], grammar: &GrammarProfile) -> Conflict {
    let Some(on) = tokens
        .windows(2)
        .position(|pair| pair[0].eq_ignore_ascii_case("on") && pair[1].eq_ignore_ascii_case("conflict"))
    else {
        return Conflict::None;
    };
    let Some(action) = tokens[on + 2..].iter().position(|token| token.eq_ignore_ascii_case("do")) else {
        return Conflict::None;
    };
    let Some((verb, rest)) = tokens[on + 3 + action..].split_first() else { return Conflict::None };
    if verb.eq_ignore_ascii_case("nothing") {
        return Conflict::Skip;
    }
    if !verb.eq_ignore_ascii_case("update") {
        return Conflict::None;
    }
    let Some((_, assignments)) = rest.split_first().filter(|(token, _)| token.eq_ignore_ascii_case("set")) else {
        return Conflict::None;
    };
    let end = assignments
        .iter()
        .position(|token| token.eq_ignore_ascii_case("where") || token.eq_ignore_ascii_case("returning"))
        .unwrap_or(assignments.len());
    if end == 0 {
        return Conflict::None;
    }
    let unchanged = assignments[..end].split(|token| token == ",").all(|assignment| {
        let [column, equals, value] = assignment else { return false };
        let name = unquote_ident_for_grammar(column, grammar);
        let value = unquote_ident_for_grammar(value, grammar);
        equals == "="
            && !name.is_empty()
            && !value.to_ascii_lowercase().starts_with("excluded.")
            && name.rsplit('.').next() == value.rsplit('.').next()
    });
    if unchanged { Conflict::GetOrCreate } else { Conflict::Update }
}

#[cfg(test)]
mod tests {
    use super::{Conflict, Insert};
    use crate::test_grammar::DOUBLE_GRAMMAR;

    fn values_rows(sql: &str) -> Option<usize> {
        Insert::observe(sql, &DOUBLE_GRAMMAR)?.values_rows
    }

    #[test]
    fn a_values_list_counts_its_rows() {
        assert_eq!(values_rows("INSERT INTO t (a, b) VALUES ($1, $2) ON CONFLICT DO NOTHING"), Some(1));
        assert_eq!(values_rows("INSERT INTO t (a, b) VALUES ($1, '(x)'), ($3, $4)"), Some(2));
        assert_eq!(values_rows("INSERT INTO t (a) SELECT a FROM u"), None);
    }

    #[test]
    fn only_a_single_complete_insert_supplies_exact_rows_and_a_conflict_action() {
        for text in [
            "INSERT INTO t (a) VALUES ('ON CONFLICT DO NOTHING')",
            "INSERT INTO t (a) VALUES (fn(1,2)) /* ON CONFLICT DO NOTHING */",
        ] {
            let input = Insert::observe(text, &DOUBLE_GRAMMAR).unwrap();
            assert_eq!(input.values_rows, Some(1));
            assert_eq!(input.conflict, Conflict::None);
        }
        assert!(Insert::observe("INSERT INTO t VALUES (1); INSERT INTO t VALUES (2)", &DOUBLE_GRAMMAR).is_none());
        assert_eq!(values_rows("INSERT INTO t (a) VALUES (1), (2"), None);
        assert_eq!(values_rows("INSERT INTO t (a) VALUES (1), (2), (3)"), Some(3));
        for (suffix, expected) in [
            ("DO NOTHING", Conflict::Skip),
            ("DO UPDATE SET a = t.a RETURNING a", Conflict::GetOrCreate),
            ("DO UPDATE SET a = EXCLUDED.a", Conflict::Update),
        ] {
            let text = format!("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) {suffix}");
            assert_eq!(Insert::observe(&text, &DOUBLE_GRAMMAR).unwrap().conflict, expected);
        }
    }
}
