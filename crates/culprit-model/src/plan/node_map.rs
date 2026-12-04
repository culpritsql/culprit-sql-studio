//! Canonical, duplicate-free numeric keys for native operator attachments.

use serde::{Deserialize, Deserializer, de};
use std::collections::BTreeMap;

pub fn decode_node_map<'de, D: Deserializer<'de>, V: Deserialize<'de>>(input: D) -> Result<BTreeMap<u32, V>, D::Error> {
    struct Nodes<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> de::Visitor<'de> for Nodes<V> {
        type Value = BTreeMap<u32, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unique decimal operator IDs")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some(key) = source.next_key::<String>()? {
                let id = key
                    .parse::<u32>()
                    .ok()
                    .filter(|id| id.to_string() == key)
                    .ok_or_else(|| de::Error::custom("invalid native operator ID"))?;
                match entries.entry(id) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(source.next_value()?);
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(de::Error::custom("duplicate native operator ID"));
                    }
                }
            }
            Ok(entries)
        }
    }
    input.deserialize_map(Nodes(std::marker::PhantomData))
}
