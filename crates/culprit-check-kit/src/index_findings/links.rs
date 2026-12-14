//! Finding IDs select possible links. Typed catalog facts establish the object they refer to.

use culprit_model::catalog::{ForeignKey, IndexStat, TableStat};
use culprit_model::finding::CatalogObjectRef;
use culprit_model::{FindingFacts, FindingId};
use std::collections::HashMap;

/// A repeated ID is ambiguous even if one of its rows would match the requested object.
pub struct CatalogLinks<'a> {
    by_id: HashMap<&'a FindingId, Option<&'a FindingFacts>>,
}

impl<'a> CatalogLinks<'a> {
    pub fn new(findings: impl IntoIterator<Item = (&'a FindingId, &'a FindingFacts)>) -> Self {
        let mut by_id = HashMap::new();
        for (id, facts) in findings {
            by_id.entry(id).and_modify(|previous| *previous = None).or_insert(Some(facts));
        }
        Self { by_id }
    }

    fn unique(&self, id: &FindingId) -> Option<&FindingFacts> {
        self.by_id.get(id).copied().flatten()
    }

    pub fn index(&self, id: FindingId, row: &IndexStat) -> Option<FindingId> {
        let facts = self.unique(&id)?;
        facts
            .catalog_refs
            .iter()
            .any(|reference| {
                matches!(reference,
                    CatalogObjectRef::Index { schema, table, index }
                        if schema == &row.schema && table == &row.table && index == &row.name
                )
            })
            .then_some(id)
    }

    pub fn table_keys<Storage>(&self, id: FindingId, row: &TableStat<Storage>, keys: &[String]) -> Option<String> {
        let facts = self.unique(&id)?;
        (facts.index_keys == keys
            && facts.catalog_refs.iter().any(|reference| {
                matches!(reference,
                    CatalogObjectRef::Table { schema, table } if schema == &row.schema && table == &row.name
                )
            }))
        .then(|| id.into_string())
    }

    pub fn foreign_key(&self, id: FindingId, row: &ForeignKey) -> Option<String> {
        let facts = self.unique(&id)?;
        (facts.index_keys == row.columns
            && facts.catalog_refs.iter().any(|reference| {
                matches!(reference,
                    CatalogObjectRef::ForeignKey { schema, table, name }
                        if schema == &row.schema && table == &row.table && name == &row.name
                )
            }))
        .then(|| id.into_string())
    }
}

pub fn index_subject_key(index: &IndexStat) -> String {
    format!("{}.{}.{}", index.schema, index.table, index.name)
}

pub fn invalid_subject_key(index_name: &str) -> String {
    format!("invalid:{index_name}")
}
