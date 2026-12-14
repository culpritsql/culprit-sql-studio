//! Resolve catalog owners for DDL diagnostics and establish exact identities before editing SQL.

use culprit_model::dialect::{CatalogIdentifier, GrammarProfile, catalog_identifier_parts_for_grammar};

use super::rewrite::SourceName;
use super::{LintIndex, LintStatementContext, LintTable, SqlLintCatalog, identifier_parts_for_grammar};

struct CatalogTarget {
    schema: Option<CatalogIdentifier>,
    name: CatalogIdentifier,
}

impl CatalogTarget {
    fn parse(grammar: &GrammarProfile, token: &str) -> Option<Self> {
        let mut parts = catalog_identifier_parts_for_grammar(grammar, token)?;
        let name = parts.pop()?;
        let schema = parts.pop();
        parts.is_empty().then_some(Self { schema, name })
    }

    fn from_name(grammar: &GrammarProfile, name: SourceName<'_>) -> Option<Self> {
        let part = |token| {
            let single = Self::parse(grammar, token)?;
            single.schema.is_none().then_some(single.name)
        };
        let schema = match name.schema {
            Some(schema) => Some(part(schema)?),
            None => None,
        };
        Some(Self { schema, name: part(name.leaf)? })
    }

    fn possible<'a, T>(
        &self,
        catalog: impl IntoIterator<Item = &'a T>,
        names: impl Fn(&T) -> (&str, &str),
    ) -> Option<&'a T> {
        let mut candidates = catalog.into_iter().filter(|item| {
            let (schema, name) = names(item);
            self.schema.as_ref().is_none_or(|part| part.could_name(schema)) && self.name.could_name(name)
        });
        let item = candidates.next()?;
        candidates.next().is_none().then_some(item)
    }

    fn resolve<'a, T>(
        &self,
        catalog: impl IntoIterator<Item = &'a T>,
        names: impl Fn(&T) -> (&str, &str),
    ) -> Option<&'a T> {
        let item = self.possible(catalog, &names)?;
        let (schema, name) = names(item);
        (self.schema.as_ref().is_none_or(|part| part.is_exact(schema)) && self.name.is_exact(name)).then_some(item)
    }
}

/// The index and its own table supply one diagnostic, including its size evidence.
pub struct IndexTarget<'a> {
    pub index: &'a LintIndex<'a>,
    pub table: &'a LintTable<'a>,
}

impl<'a> LintStatementContext<'a> {
    pub fn drop_index_target(&self) -> Option<IndexTarget<'a>> {
        let [verb, kind, tail @ ..] = self.upper else { return None };
        if verb != "DROP" || kind != "INDEX" {
            return None;
        }
        let conditional = matches!(tail, [first, second, ..] if first == "IF" && second == "EXISTS");
        let index = self.tokens.get(if conditional { 4 } else { 2 })?;
        let on = match self.upper.iter().position(|token| token == "ON") {
            Some(pos) => Some(self.tokens.get(pos + 1)?.as_str()),
            None => None,
        };
        self.catalog.index_target(self.profile.grammar(), index, on)
    }
}

impl<'a> SqlLintCatalog<'a> {
    pub fn index_target(&'a self, grammar: &GrammarProfile, raw: &str, on: Option<&str>) -> Option<IndexTarget<'a>> {
        let table = match on {
            Some(raw) => Some(self.diagnostic_table(grammar, raw)?),
            None => None,
        };
        let candidates =
            self.indexes.iter().filter(|row| table.is_none_or(|t| row.schema == t.schema && row.table == t.name));
        let index = match identifier_parts_for_grammar(raw, grammar)?.as_slice() {
            [_, _] => CatalogTarget::parse(grammar, raw)?.resolve(candidates, |row| (row.schema, row.name))?,
            // A bare name can support a caution even when search-path or case
            // ambiguity prevents an automatic edit.
            [leaf] => candidates
                .filter(|row| row.name.eq_ignore_ascii_case(leaf))
                .min_by_key(|row| row.name != leaf.as_str())?,
            _ => return None,
        };
        Some(IndexTarget { index, table: self.index_owner(index)? })
    }

    fn diagnostic_table(&self, grammar: &GrammarProfile, raw: &str) -> Option<&LintTable<'a>> {
        match identifier_parts_for_grammar(raw, grammar)?.as_slice() {
            [_, _] => CatalogTarget::parse(grammar, raw)?.possible(&self.tables, |row| (row.schema, row.name)),
            [name] => self.tables.iter().find(|row| row.name.eq_ignore_ascii_case(name)),
            _ => None,
        }
    }

    fn index_owner(&self, index: &LintIndex<'_>) -> Option<&LintTable<'a>> {
        let mut owners = self.tables.iter().filter(|row| row.schema == index.schema && row.name == index.table);
        let table = owners.next()?;
        owners.next().is_none().then_some(table)
    }
}

/// A diagnostic can authorize SQL only when its row is the unique exact match.
pub fn established_table(
    grammar: &GrammarProfile,
    catalog: &SqlLintCatalog<'_>,
    name: SourceName<'_>,
    diagnostic: &LintTable<'_>,
) -> bool {
    CatalogTarget::from_name(grammar, name)
        .and_then(|target| target.resolve(&catalog.tables, |table| (table.schema, table.name)))
        .is_some_and(|candidate| std::ptr::eq(candidate, diagnostic))
}

/// For table-local indexes the caller has already established the ON table.
pub fn established_index(
    grammar: &GrammarProfile,
    catalog: &SqlLintCatalog<'_>,
    name: SourceName<'_>,
    index: &LintIndex<'_>,
    table: &LintTable<'_>,
    table_local: bool,
) -> bool {
    let Some(target) = CatalogTarget::from_name(grammar, name) else {
        return false;
    };
    let candidates =
        catalog.indexes.iter().filter(|row| !table_local || (row.schema == table.schema && row.table == table.name));
    let candidate = target.resolve(candidates, |row| (row.schema, row.name));
    // The catalog's index owner also needs to agree with the diagnostic's size evidence.
    candidate.is_some_and(|candidate| std::ptr::eq(candidate, index))
        && catalog.index_owner(index).is_some_and(|owner| std::ptr::eq(owner, table))
}
