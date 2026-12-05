use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use culprit_model::Result;

/// Bind only schema paths covered by the native filename encoding below.
pub fn innodb_schema_path(name: &str) -> Option<String> {
    if name.is_empty()
        || !name.bytes().all(|byte| (byte.is_ascii_graphic() || byte == b' ') && !matches!(byte, b'/' | b'\\'))
        || name.starts_with("#mysql50#")
    {
        return None;
    }
    let mut path = String::new();
    for byte in name.bytes() {
        if plain_filename_byte(byte) {
            path.push(char::from(byte));
        } else {
            write!(path, "@{byte:04x}").ok()?;
        }
    }
    // Both servers can suffix reserved device names with @@@. Do not bind a guessed namespace.
    (!reserved_device_name(&path)).then_some(path)
}

fn reserved_device_name(name: &str) -> bool {
    if !matches!(name.len(), 3 | 4) {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(upper.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9'])
}

fn plain_filename_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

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
            [table] => Some(Self::new(decode_filename(table)?, None, None)),
            [table, p, part] if p.eq_ignore_ascii_case("p") => {
                Some(Self::new(decode_filename(table)?, Some(decode_filename(part)?), None))
            }
            [table, p, part, sp, subpart] if p.eq_ignore_ascii_case("p") && sp.eq_ignore_ascii_case("sp") => {
                Some(Self::new(decode_filename(table)?, Some(decode_filename(part)?), Some(decode_filename(subpart)?)))
            }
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
            let key = decode_filename(&table.replace('#', "@0023")).ok_or_else(crate::invalid)?;
            *dictionary.key_counts.entry(key.clone()).or_default() += 1;
            if let Some(leaf) = NativeLeaf::parse(table) {
                dictionary.by_leaf.entry(leaf).and_modify(|previous| *previous = None).or_insert(Some(key));
            }
        }
        Ok(dictionary)
    }
}

/// The filename charset leaves plain ASCII unchanged and escapes punctuation as `@hhhh`.
/// Compact Unicode escapes and internal suffixes require proof this decoder cannot supply.
fn decode_filename(name: &str) -> Option<String> {
    let mut decoded = String::new();
    let mut remaining = name.as_bytes();
    while let Some((&first, rest)) = remaining.split_first() {
        if plain_filename_byte(first) {
            decoded.push(char::from(first));
            remaining = rest;
            continue;
        }
        if first != b'@' {
            return None;
        }
        let (escape, rest) = rest.split_at_checked(4)?;
        if !escape.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let code = u32::from_str_radix(std::str::from_utf8(escape).ok()?, 16).ok()?;
        let character = char::from_u32(code)?;
        if character == '\0' || character == '/' {
            return None;
        }
        decoded.push(character);
        remaining = rest;
    }
    (!decoded.is_empty()).then_some(decoded)
}
