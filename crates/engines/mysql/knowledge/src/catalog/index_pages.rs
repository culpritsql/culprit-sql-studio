//! Attribute InnoDB index sizes only when the catalog identifies every physical leaf.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::Result;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Leaf {
    table: String,
    partition: Option<String>,
    subpartition: Option<String>,
}

#[derive(Default)]
pub struct IndexPages {
    leaves: BTreeMap<String, BTreeSet<Leaf>>,
    owners: BTreeMap<String, BTreeSet<Leaf>>,
    pages: BTreeMap<Leaf, BTreeMap<String, Option<u64>>>,
}

impl IndexPages {
    /// INFORMATION_SCHEMA.PARTITIONS has one row per physical leaf, including one for an unpartitioned table.
    pub fn declare(
        &mut self,
        table: String,
        partition: Option<String>,
        subpartition: Option<String>,
        statistics_key: Option<String>,
    ) -> Result<()> {
        if table.is_empty()
            || statistics_key.as_deref() == Some("")
            || partition.as_deref() == Some("")
            || subpartition.as_deref() == Some("")
            || (partition.is_none() && subpartition.is_some())
        {
            return Err(crate::invalid());
        }
        let leaf = Leaf { table, partition, subpartition };
        if !self.leaves.entry(leaf.table.clone()).or_default().insert(leaf.clone()) {
            return Err(crate::invalid());
        }
        if let Some(key) = statistics_key {
            self.owners.entry(key).or_default().insert(leaf);
        }
        Ok(())
    }

    pub fn statistics_keys(&self) -> impl Iterator<Item = &str> {
        self.owners.iter().filter(|(_, owners)| owners.len() == 1).map(|(key, _)| key.as_str())
    }

    pub fn unpartitioned_table(&self, statistics_key: &str) -> Option<&str> {
        let owners = self.owners.get(statistics_key)?;
        let leaf = owners.first()?;
        (owners.len() == 1 && leaf.partition.is_none() && self.leaves.get(&leaf.table)?.len() == 1)
            .then_some(leaf.table.as_str())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_native_key_cannot_supply_size_or_analysis_time_to_either_owner() {
        let mut pages = IndexPages::default();
        let key = "events#p#east";
        pages.declare("events".into(), Some("East".into()), None, Some(key.into())).unwrap();
        pages.declare(key.into(), None, None, Some(key.into())).unwrap();
        pages.record(key, "PRIMARY", Some(3));
        assert_eq!(pages.bytes("events", "PRIMARY", 4096), None);
        assert_eq!(pages.bytes(key, "PRIMARY", 4096), None);
        assert_eq!(pages.unpartitioned_table(key), None);
    }
}
