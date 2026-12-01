//! Decode journal maps before serde can replace an earlier entry with the same key.
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    marker::PhantomData,
};

struct Unique<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Unique<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Map<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Map<T> {
            type Value = Unique<T>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a journal map with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut records = BTreeMap::new();
                while let Some(key) = map.next_key()? {
                    let Entry::Vacant(slot) = records.entry(key) else {
                        return Err(A::Error::custom("duplicate journal key"));
                    };
                    slot.insert(map.next_value()?);
                }
                Ok(Unique(records))
            }
        }
        decoder.deserialize_map(Map(PhantomData))
    }
}

pub(super) fn flat<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    decoder: D,
) -> Result<BTreeMap<String, T>, D::Error> {
    Ok(Unique::deserialize(decoder)?.0)
}

pub(super) fn nested<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    decoder: D,
) -> Result<super::ResourceHistory<T>, D::Error> {
    Ok(Unique::<Unique<T>>::deserialize(decoder)?.0.into_iter().map(|(key, records)| (key, records.0)).collect())
}
