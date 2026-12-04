//! Preserve repeated JSON members until the owner of the input decides how to handle them.
use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};

pub(crate) enum Json {
    Scalar(Value),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Ordinary profile metadata keeps the JSON map's last-member behavior.
    pub(crate) fn get(&self, name: &str) -> Option<&Self> {
        self.fields().iter().rfind(|(key, _)| key == name).map(|(_, value)| value)
    }

    pub(crate) fn members<'a>(&'a self, name: &'a str) -> impl DoubleEndedIterator<Item = &'a Self> {
        self.fields().iter().filter(move |(key, _)| key == name).map(|(_, value)| value)
    }

    pub(crate) fn fields(&self) -> &[(String, Self)] {
        match self {
            Self::Object(fields) => fields,
            _ => &[],
        }
    }

    pub(crate) fn items(&self) -> &[Self] {
        match self {
            Self::Array(items) => items,
            _ => &[],
        }
    }

    pub(crate) fn scalar(&self) -> Option<&Value> {
        match self {
            Self::Scalar(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        self.scalar()?.as_str()
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        self.scalar()?.as_bool()
    }
}

/// A stored report's delta encoding needs a Value. Refuse duplicates before that conversion
/// can erase two different interpretations of a plan owner or per-node native fact.
pub(crate) fn read_unique(bytes: &[u8]) -> serde_json::Result<Value> {
    use serde::de::Error as _;

    fn convert(value: Json) -> serde_json::Result<Value> {
        match value {
            Json::Scalar(value) => Ok(value),
            Json::Array(items) => items.into_iter().map(convert).collect::<serde_json::Result<_>>().map(Value::Array),
            Json::Object(fields) => {
                let mut object = serde_json::Map::new();
                for (key, value) in fields {
                    if object.contains_key(&key) {
                        return Err(serde_json::Error::custom("duplicate JSON member"));
                    }
                    object.insert(key, convert(value)?);
                }
                Ok(Value::Object(object))
            }
        }
    }

    convert(serde_json::from_slice(bytes)?)
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PreserveMembers;

        impl<'de> Visitor<'de> for PreserveMembers {
            type Value = Json;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Json::Object(fields))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Json, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = sequence.next_element()? {
                    items.push(item);
                }
                Ok(Json::Array(items))
            }

            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Scalar(Value::Null))
            }

            fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
                Ok(Json::Scalar(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
                Ok(Json::Scalar(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
                Ok(Json::Scalar(value.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Json, E> {
                let number = Number::from_f64(value).ok_or_else(|| E::custom("invalid JSON number"))?;
                Ok(Json::Scalar(Value::Number(number)))
            }

            fn visit_str<E>(self, value: &str) -> Result<Json, E> {
                Ok(Json::Scalar(Value::String(value.into())))
            }

            fn visit_string<E>(self, value: String) -> Result<Json, E> {
                Ok(Json::Scalar(Value::String(value)))
            }
        }

        deserializer.deserialize_any(PreserveMembers)
    }
}
