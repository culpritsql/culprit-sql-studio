//! Catalog identity checks for automatic SQL. Diagnostic lookup belongs to the individual lint rules.

use culprit_model::dialect::{CatalogIdentifier, GrammarProfile, catalog_identifier_parts_for_grammar};

use super::rewrite::SourceName;
use super::{LintIndex, LintTable, SqlLintCatalog};

struct CatalogTarget {
    schema: Option<CatalogIdentifier>,
    name: CatalogIdentifier,
}

impl CatalogTarget {
    fn from_name(grammar: &GrammarProfile, name: SourceName<'_>) -> Option<Self> {
        let part = |token| catalog_identifier_parts_for_grammar(grammar, token)?.pop();
        let schema = match name.schema {
            Some(schema) => Some(part(schema)?),
            None => None,
        };
        Some(Self { schema, name: part(name.leaf)? })
    }

    fn resolve<'a, T>(
        &self,
        catalog: impl IntoIterator<Item = &'a T>,
        names: impl Fn(&T) -> (&str, &str),
    ) -> Option<&'a T> {
        let mut candidates = catalog.into_iter().filter(|item| {
            let (schema, name) = names(item);
            self.schema.as_ref().is_none_or(|part| part.could_name(schema)) && self.name.could_name(name)
        });
        let item = candidates.next()?;
        let (schema, name) = names(item);
        (candidates.next().is_none()
            && self.schema.as_ref().is_none_or(|part| part.is_exact(schema))
            && self.name.is_exact(name))
        .then_some(item)
    }
}

/// A diagnostic can authorize SQL only when its row is the unique exact match.
pub(super) fn established_table(
    grammar: &GrammarProfile,
    catalog: &SqlLintCatalog<'_>,
    name: SourceName<'_>,
    diagnostic: &LintTable<'_>,
) -> bool {
    CatalogTarget::from_name(grammar, name)
        .and_then(|target| target.resolve(catalog.tables, |table| (table.schema, table.name)))
        .is_some_and(|candidate| std::ptr::eq(candidate, diagnostic))
}

/// For table-local indexes the caller has already established the ON table.
pub(super) fn established_index(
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
    let mut owners = catalog.tables.iter().filter(|row| row.schema == index.schema && row.name == index.table);
    candidate.is_some_and(|candidate| std::ptr::eq(candidate, index))
        && owners.next().is_some_and(|owner| std::ptr::eq(owner, table))
        && owners.next().is_none()
}
