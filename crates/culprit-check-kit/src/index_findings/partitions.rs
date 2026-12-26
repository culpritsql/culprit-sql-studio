//! The partitions that a new index of their table has to cover.
//!
//! A scan lists a partition like any other table, and says which one it's a part of.
use culprit_model::{NewIndexPart, Profile, catalog::TableStat};
use std::collections::{HashMap, HashSet};

/// A partition, and the one above it by its place in the same list. `None` is a partition of the table itself.
#[derive(Clone, Copy)]
pub struct TablePartition<'a> {
    row: &'a TableStat,
    below: Option<usize>,
}

/// Every partition of a table, and the partitions of these. Each comes before its own.
pub fn partitions_of<'a>(
    tables: impl Iterator<Item = &'a TableStat>,
    schema: &str,
    table: &str,
) -> Vec<TablePartition<'a>> {
    let mut under: HashMap<&str, Vec<&TableStat>> = HashMap::new();
    for row in tables {
        if let Some(above) = row.partition_of.as_deref() {
            under.entry(above).or_default().push(row);
        }
    }
    let mut found: Vec<TablePartition<'a>> = Vec::new();
    let mut above = (format!("{schema}.{table}"), None);
    for next in 0.. {
        let own = under.remove(above.0.as_str()).unwrap_or_default();
        found.extend(own.into_iter().map(|row| TablePartition { row, below: above.1 }));
        let Some(TablePartition { row, .. }) = found.get(next) else { break };
        above = (format!("{}.{}", row.schema, row.name), Some(next));
    }
    found
}

/// The part that each partition gets of the index called `whole`.
pub(super) fn parts<'a>(
    partitions: &[TablePartition<'a>],
    whole: &str,
    keys: &[String],
    profile: &Profile,
) -> Vec<NewIndexPart<'a>> {
    let mut names = NewNames::new(profile, keys);
    names.keep(whole);
    let part = |partition: &TablePartition<'a>| NewIndexPart {
        schema: &partition.row.schema,
        table: &partition.row.name,
        kind: partition.row.kind.as_deref(),
        name: names.for_table(&partition.row.name),
        below: partition.below,
    };
    partitions.iter().map(part).collect()
}

/// Names for the indexes that one script creates. No two are alike, not even if a long one had to be cut.
pub struct NewNames<'a> {
    profile: &'a Profile,
    keys: &'a [String],
    taken: HashSet<String>,
}

impl<'a> NewNames<'a> {
    pub fn new(profile: &'a Profile, keys: &'a [String]) -> Self {
        Self { profile, keys, taken: HashSet::new() }
    }

    /// An index that has its name already.
    pub fn keep(&mut self, name: &str) {
        self.taken.insert(name.to_owned());
    }

    pub fn for_table(&mut self, table: &str) -> String {
        let name = super::generated_name(self.profile, table, self.keys);
        let numbered = (2..).map(|nth| format!("{name}_{nth}"));
        let free = std::iter::once(name.clone()).chain(numbered).find(|name| !self.taken.contains(name));
        let name = free.unwrap_or(name);
        self.taken.insert(name.clone());
        name
    }
}

#[cfg(test)]
mod tests;
