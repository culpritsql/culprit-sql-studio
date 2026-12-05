//! Attribute InnoDB page counts to the index catalog that supplied the table names.
use std::collections::{BTreeMap, BTreeSet};

pub struct IndexPages {
    tables: BTreeSet<String>,
    indexes: BTreeMap<(String, String), PhysicalPages>,
}

#[derive(Default)]
struct PhysicalPages {
    counts: BTreeMap<String, Option<u64>>,
}

impl IndexPages {
    pub fn new(tables: impl Iterator<Item = String>) -> Self {
        Self { tables: tables.collect(), indexes: BTreeMap::new() }
    }

    pub fn record(&mut self, physical_table: String, index: String, pages: Option<u64>) {
        let partition = physical_table.split_once("#P#").or_else(|| physical_table.split_once("#p#"));
        let parent = partition.and_then(|(table, _)| self.tables.get(table));
        let exact = self.tables.get(&physical_table);
        let ambiguous = parent.is_some() && exact.is_some();
        for table in exact.into_iter().chain(parent) {
            let parts = self.indexes.entry((table.clone(), index.to_ascii_lowercase())).or_default();
            let count = if ambiguous { None } else { pages };
            parts.record(&physical_table, count);
        }
    }

    pub fn bytes(&self, table: &str, index: &str, page_size: u64) -> Option<u64> {
        let parts = self.indexes.get(&(table.to_owned(), index.to_ascii_lowercase()))?;
        parts.total(table)?.checked_mul(page_size).filter(|_| page_size > 0)
    }
}

impl PhysicalPages {
    fn record(&mut self, physical_table: &str, pages: Option<u64>) {
        self.counts.entry(physical_table.to_owned()).and_modify(|count| *count = None).or_insert(pages);
    }

    fn total(&self, table: &str) -> Option<u64> {
        if self.counts.len() > 1 && self.counts.contains_key(table) {
            return None;
        }
        self.counts.values().try_fold(0u64, |total, count| total.checked_add((*count)?))
    }
}
