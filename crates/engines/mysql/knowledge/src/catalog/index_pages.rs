//! Attribute InnoDB index sizes only when the catalog identifies every physical leaf.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::Result;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Leaf {
    table: String,
    partition: Option<String>,
    subpartition: Option<String>,
}

impl Leaf {
    fn physical_name(&self, partition_marker: &str, subpartition_marker: &str) -> String {
        let mut name = self.table.clone();
        if let Some(partition) = &self.partition {
            name.push_str(partition_marker);
            name.push_str(partition);
        }
        if let Some(subpartition) = &self.subpartition {
            name.push_str(subpartition_marker);
            name.push_str(subpartition);
        }
        name
    }
}

#[derive(Default)]
pub struct IndexPages {
    leaves: BTreeMap<String, BTreeSet<Leaf>>,
    owners: BTreeMap<String, BTreeSet<Leaf>>,
    pages: BTreeMap<Leaf, BTreeMap<String, Option<u64>>>,
}

impl IndexPages {
    /// INFORMATION_SCHEMA.PARTITIONS has one row per physical leaf, including one for an unpartitioned table.
    pub fn declare(&mut self, table: String, partition: Option<String>, subpartition: Option<String>) -> Result<()> {
        if table.is_empty()
            || partition.as_deref() == Some("")
            || subpartition.as_deref() == Some("")
            || (partition.is_none() && subpartition.is_some())
        {
            return Err(crate::invalid());
        }
        let leaf = Leaf { table, partition, subpartition };
        self.leaves.entry(leaf.table.clone()).or_default().insert(leaf.clone());
        for physical in [leaf.physical_name("#p#", "#sp#"), leaf.physical_name("#P#", "#SP#")] {
            self.owners.entry(physical).or_default().insert(leaf.clone());
        }
        Ok(())
    }

    pub fn record(&mut self, physical: &str, index: &str, pages: Option<u64>) {
        let Some(owners) = self.owners.get(physical) else { return };
        let pages = if owners.len() == 1 { pages } else { None };
        for owner in owners {
            self.pages
                .entry(owner.clone())
                .or_default()
                .entry(index.to_ascii_lowercase())
                .and_modify(|value| *value = None)
                .or_insert(pages);
        }
    }

    pub fn bytes(&self, table: &str, index: &str, page_size: u64) -> Option<u64> {
        let leaves = self.leaves.get(table)?;
        if page_size == 0 || (leaves.len() > 1 && leaves.iter().any(|leaf| leaf.partition.is_none())) {
            return None;
        }
        let index = index.to_ascii_lowercase();
        let pages = leaves
            .iter()
            .try_fold(0u64, |total, leaf| total.checked_add(self.pages.get(leaf)?.get(&index).copied().flatten()?))?;
        pages.checked_mul(page_size)
    }
}
