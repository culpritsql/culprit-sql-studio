use std::collections::{BTreeMap, BTreeSet};

use super::innodb_filename::{decode_component, plain_filename_byte, reserved_device_name};
use culprit_model::Result;

pub struct InnoDbLeaf {
    pub table: String,
    pub native_table: String,
    pub partition: Option<String>,
    pub subpartition: Option<String>,
}

impl InnoDbLeaf {
    pub fn needs_dictionary(&self) -> bool {
        self.partition.is_some()
            || self.native_table.is_empty()
            || !self.native_table.bytes().all(plain_filename_byte)
            || reserved_device_name(&self.native_table)
    }

    pub fn statistics_key(&self, dictionary: Option<&InnoDbDictionary>) -> Option<String> {
        let Some(dictionary) = dictionary else {
            // An unpartitioned plain identifier has no file escapes or partition marker that can alias it.
            return (!self.needs_dictionary()).then(|| self.native_table.clone());
        };
        let key = dictionary.by_leaf.get(&self.native_identity())?.as_ref()?;
        (dictionary.key_counts.get(key) == Some(&1)).then(|| key.clone())
    }

    fn native_identity(&self) -> NativeLeaf {
        NativeLeaf::new(self.native_table.clone(), self.partition.clone(), self.subpartition.clone())
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct NativeLeaf {
    table: String,
    partition: Option<String>,
    subpartition: Option<String>,
}

impl NativeLeaf {
    fn new(table: String, mut partition: Option<String>, mut subpartition: Option<String>) -> Self {
        // Partition identifiers are case insensitive. This comparison never changes the observed stats key.
        for component in [&mut partition, &mut subpartition].into_iter().flatten() {
            component.make_ascii_lowercase();
        }
        Self { table, partition, subpartition }
    }

    fn parse(name: &str) -> Option<Self> {
        let fields: Vec<_> = name.split('#').collect();
        match fields.as_slice() {
            [table] => Some(Self::new(decode_component(table)?, None, None)),
            [table, p, part] if p.eq_ignore_ascii_case("p") => {
                Some(Self::new(decode_component(table)?, Some(decode_component(part)?), None))
            }
            [table, p, part, sp, subpart] if p.eq_ignore_ascii_case("p") && sp.eq_ignore_ascii_case("sp") => Some(
                Self::new(decode_component(table)?, Some(decode_component(part)?), Some(decode_component(subpart)?)),
            ),
            // An internal dictionary entry can compete for a key without naming a logical table leaf.
            _ => None,
        }
    }
}

/// Correlate only complete dictionary reads. Count the decoded keys of ALL rows in the selected schema
/// before assigning any to leaves. The same decoded key can come from an escaped literal or a partition.
#[derive(Default)]
pub struct InnoDbDictionary {
    by_leaf: BTreeMap<NativeLeaf, Option<String>>,
    key_counts: BTreeMap<String, usize>,
}

impl InnoDbDictionary {
    pub fn covers(&self, leaves: &[InnoDbLeaf]) -> bool {
        let tables: BTreeSet<_> = leaves.iter().map(|leaf| leaf.native_table.as_str()).collect();
        let expected: BTreeSet<_> = leaves.iter().map(InnoDbLeaf::native_identity).collect();
        let observed = self.by_leaf.keys().filter(|leaf| tables.contains(leaf.table.as_str()));
        expected.iter().eq(observed)
    }

    pub fn read(schema: &str, names: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut dictionary = Self::default();
        for name in names {
            let (namespace, table) = name.split_once('/').ok_or_else(crate::invalid)?;
            if namespace != schema {
                return Err(crate::invalid());
            }
            // InnoDB's persistent stats writer preserves literal partition separators when it decodes
            // the physical filename. Keep that key byte for byte, and split structure before decoding.
            if table.is_empty() {
                return Err(crate::invalid());
            }
            let key = table
                .split('#')
                .map(|part| if part.is_empty() { Some(String::new()) } else { decode_component(part) })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(crate::invalid)?
                .join("#");
            *dictionary.key_counts.entry(key.clone()).or_default() += 1;
            if let Some(leaf) = NativeLeaf::parse(table) {
                dictionary.by_leaf.entry(leaf).and_modify(|previous| *previous = None).or_insert(Some(key));
            }
        }
        Ok(dictionary)
    }
}
