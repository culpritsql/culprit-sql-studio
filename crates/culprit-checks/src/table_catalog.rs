//! Catalog identity by component, independent of how each engine parses a quoted identifier.
use std::collections::HashMap;

/// Identifier punctuation is part of the name. Keep the two components separate
/// even when a rendered schema or table contains a dot.
pub(crate) type TableKey = (String, String);

pub(crate) fn folded_key(schema: &str, name: &str) -> TableKey {
    (schema.to_ascii_lowercase(), name.to_ascii_lowercase())
}

/// Ambiguity proves presence, but cannot select one row or authorize a specific action.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TableMatch {
    Unique(usize),
    Ambiguous,
}

pub(crate) struct TableCatalogIndex {
    qualified: HashMap<TableKey, TableMatch>,
    leaf: HashMap<String, TableMatch>,
}

impl TableCatalogIndex {
    /// Callers supply the names normalized by the same rules as the lookup.
    pub(crate) fn new(names: impl Iterator<Item = TableKey>) -> Self {
        let mut qualified = HashMap::with_capacity(names.size_hint().0);
        let mut leaf = HashMap::with_capacity(names.size_hint().0);
        for (position, (schema, name)) in names.enumerate() {
            let entry = TableMatch::Unique(position);
            qualified.entry((schema, name.clone())).and_modify(|slot| *slot = TableMatch::Ambiguous).or_insert(entry);
            leaf.entry(name).and_modify(|slot| *slot = TableMatch::Ambiguous).or_insert(entry);
        }
        Self { qualified, leaf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.qualified.is_empty()
    }

    pub(crate) fn lookup(&self, schema: Option<String>, name: String) -> Option<TableMatch> {
        match schema {
            Some(schema) => self.qualified.get(&(schema, name)),
            None => self.leaf.get(&name),
        }
        .copied()
    }
}

#[cfg(test)]
mod tests {
    use super::{TableCatalogIndex, TableMatch, folded_key};

    #[test]
    fn ambiguous_tables_prove_presence_but_only_a_unique_component_match_selects_a_row() {
        let names = [("a.b", "c"), ("a", "b.c"), ("a", "c"), ("A", "C")];
        let index = TableCatalogIndex::new(names.into_iter().map(|(schema, name)| folded_key(schema, name)));
        let lookup = |schema: Option<&str>, table: &str| index.lookup(schema.map(str::to_owned), table.to_owned());
        assert_eq!(lookup(Some("a.b"), "c"), Some(TableMatch::Unique(0)));
        assert_eq!(lookup(Some("a"), "b.c"), Some(TableMatch::Unique(1)));
        assert_eq!(lookup(None, "c"), Some(TableMatch::Ambiguous));
        assert_eq!(lookup(Some("a"), "c"), Some(TableMatch::Ambiguous));
        assert_eq!(lookup(Some("b"), "c"), None);
    }
}
