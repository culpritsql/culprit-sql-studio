//! Duplicate-free, bounded JSON for native plan facts and EXPLAIN redaction.

use std::fmt;

use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

const MAX_NATIVE_BYTES: usize = 8 * 1024 * 1024;
const MAX_NATIVE_DEPTH: usize = 64;
pub(super) const MAX_JSON_PLAN_DEPTH: usize = 128;
// Bound structural entries as well as decoded text with the same budget on every target.
const NODE_BUDGET_BYTES: usize = 32;

/// Refuse duplicate keys before conversion to a JSON object can erase their meaning.
/// Reserve a separate structural allowance so dense arrays cannot expand without bound.
pub(super) fn explain(text: &str) -> serde_json::Result<Value> {
    let mut budget = 2 * super::MAX_PLAN_BYTES;
    let mut parser = serde_json::Deserializer::from_str(text);
    let value = BoundedJson { budget: &mut budget, remaining_depth: MAX_JSON_PLAN_DEPTH }.deserialize(&mut parser)?;
    parser.end()?;
    Ok(value)
}

pub(super) struct NativeFacts(Value);

impl NativeFacts {
    pub(super) fn into_json(self) -> Value {
        self.0
    }
}

impl<'de> Deserialize<'de> for NativeFacts {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let mut budget = MAX_NATIVE_BYTES;
        BoundedJson { budget: &mut budget, remaining_depth: MAX_NATIVE_DEPTH }.deserialize(input).map(Self)
    }
}

struct BoundedJson<'a> {
    budget: &'a mut usize,
    remaining_depth: usize,
}

impl BoundedJson<'_> {
    fn charge<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
        *self.budget = self.budget.checked_sub(bytes).ok_or_else(|| E::custom("native facts exceed their budget"))?;
        Ok(())
    }

    fn member(&mut self) -> BoundedJson<'_> {
        BoundedJson { budget: self.budget, remaining_depth: self.remaining_depth - 1 }
    }
}

impl<'de> DeserializeSeed<'de> for BoundedJson<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(mut self, input: D) -> Result<Value, D::Error> {
        if self.remaining_depth == 0 {
            return Err(de::Error::custom("native facts exceed their depth"));
        }
        self.charge::<D::Error>(NODE_BUDGET_BYTES)?;
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedJson<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded native plan facts")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut source: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = source.next_key::<String>()? {
            self.charge::<A::Error>(key.len())?;
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate member in native facts"));
            }
            object.insert(key, source.next_value_seed(self.member())?);
        }
        Ok(Value::Object(object))
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut source: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(value) = source.next_element_seed(self.member())? {
            items.push(value);
        }
        Ok(Value::Array(items))
    }

    fn visit_str<E: de::Error>(mut self, value: &str) -> Result<Value, E> {
        self.charge::<E>(value.len())?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(mut self, value: String) -> Result<Value, E> {
        self.charge::<E>(value.len())?;
        Ok(Value::String(value))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}
