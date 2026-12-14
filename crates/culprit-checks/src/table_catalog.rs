//! Catalog identity by component, independent of how each engine parses a quoted identifier.
use std::collections::HashMap;

use culprit_check_kit::statement_handle::write_destination;
use culprit_model::catalog::TableMatch;
use culprit_model::finding::CatalogObjectRef;
use culprit_model::plan::{NodeKind, PortablePlan};
use culprit_model::sql::{ReadDestination, read_destination_for_grammar};
use culprit_model::{PlanRelationName, Profile};
use culprit_plans::insights::relational_input_kind;

/// Identifier punctuation is part of the name. Keep the two components separate
/// even when a rendered schema or table contains a dot.
pub(crate) type TableKey = (String, String);

/// A table decision has exactly one observed table. A display name may
/// describe more than one schema/table pair and cannot identify the owner.
pub(crate) fn table_reference(references: &[CatalogObjectRef]) -> Option<(&str, &str)> {
    let mut owners = references.iter().filter_map(|owner| match owner {
        CatalogObjectRef::Table { schema, table } => Some((schema.as_str(), table.as_str())),
        _ => None,
    });
    let owner = owners.next()?;
    owners.next().is_none().then_some(owner)
}

/// A quiet parent can be recorded alongside an unindexed child. The key
/// identifies the child regardless of the order of the supporting rows.
pub(crate) fn foreign_key_table(references: &[CatalogObjectRef]) -> Option<(&str, &str)> {
    let mut keys = references.iter().filter_map(|reference| match reference {
        CatalogObjectRef::ForeignKey { schema, table, .. } => Some((schema.as_str(), table.as_str())),
        _ => None,
    });
    let Some(child) = keys.next() else { return table_reference(references) };
    let recorded = references.iter().any(|reference| {
        matches!(
            reference,
            CatalogObjectRef::Table { schema, table } if (schema.as_str(), table.as_str()) == child
        )
    });
    (keys.next().is_none() && recorded).then_some(child)
}

pub(crate) fn folded_key(schema: &str, name: &str) -> TableKey {
    (schema.to_ascii_lowercase(), name.to_ascii_lowercase())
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

/// All relations needed to attribute a statement. A modification names its
/// destination, while a read needs evidence for every accessed table.
pub(crate) enum StatementTables<'a> {
    Write(PlanRelationName),
    Read(Vec<&'a PlanRelationName>),
}

impl<'a> StatementTables<'a> {
    pub(crate) fn resolve(text: &str, plan: Option<&'a PortablePlan>, profile: &Profile) -> Option<Self> {
        if plan.is_some_and(|plan| &plan.engine != profile.id) {
            return None;
        }
        let grammar = profile.grammar();
        if let Some(target) = write_destination(text, plan, grammar, |name| Some(name.clone())) {
            return Some(Self::Write(target));
        }
        let plan = plan?;
        if read_destination_for_grammar(text, grammar)? != ReadDestination::Client {
            return None;
        }
        let mut tables = Vec::new();
        for node in plan.nodes() {
            if node.kind == NodeKind::Modify || relational_input_kind(node).is_some() {
                return None;
            }
            if let Some(name) = node.advice_relation(profile.plan) {
                tables.push(name);
            } else if matches!(node.kind, NodeKind::Scan | NodeKind::Seek | NodeKind::Lookup)
                || node.names.relation.is_some()
            {
                return None;
            }
        }
        (!tables.is_empty()).then_some(Self::Read(tables))
    }

    pub(crate) fn relations(&self) -> impl Iterator<Item = &PlanRelationName> {
        let (target, reads) = match self {
            Self::Write(name) => (Some(name), &[][..]),
            Self::Read(names) => (None, names.as_slice()),
        };
        target.into_iter().chain(reads.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::{TableCatalogIndex, folded_key};
    use culprit_model::catalog::TableMatch;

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
