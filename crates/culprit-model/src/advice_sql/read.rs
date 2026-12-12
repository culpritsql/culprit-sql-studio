//! Bounded wire admission shared by ordinary, suggested and deferred deadlock advice.
//! Read the parts directly so an internally tagged suggestion cannot first buffer the whole array.

use super::{
    AdviceFragment, AdviceFragmentSet, AdviceIdentifierQuote, AdviceLiteralStyle, AdvicePart, AdviceSizeUnit,
    AdviceSql, MAX_ADVICE_EXPRESSION_BYTES, MAX_ADVICE_IDENTIFIER_BYTES, MAX_ADVICE_PARTS, MAX_ADVICE_TOTAL_BYTES,
    MAX_ADVICE_VALUE_BYTES, SensitiveKind, StatementSqlSource, SuggestedSql, intern_for_active_read,
};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Struct derives also accept positional arrays. Public advice requires named fields,
/// including a tag when embedded in a suggestion.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an advice SQL object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object::<T>(std::marker::PhantomData))
}

/// Deadlock graphs can declare the engine after the fixes. Keep product fragments
/// private until their exact owner's registry can intern them.
pub(crate) struct DeferredAdviceSql {
    parts: BoundedParts,
}

impl<'de> Deserialize<'de> for DeferredAdviceSql {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            parts: BoundedParts,
        }
        let Fields { parts } = object(deserializer)?;
        Ok(Self { parts })
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum DeferredAdvicePart {
    Product {
        #[serde(deserialize_with = "bounded_text::<_, MAX_ADVICE_TOTAL_BYTES>")]
        text: String,
    },
    ProductNumber {
        value: i64,
    },
    ProductSize {
        value: u64,
        unit: AdviceSizeUnit,
    },
    SchemaObject {
        #[serde(deserialize_with = "bounded_text::<_, MAX_ADVICE_IDENTIFIER_BYTES>")]
        name: String,
        #[serde(default)]
        quote: AdviceIdentifierQuote,
    },
    SensitiveIdentifier {
        sensitive: SensitiveKind,
        #[serde(deserialize_with = "bounded_text::<_, MAX_ADVICE_IDENTIFIER_BYTES>")]
        value: String,
        #[serde(default)]
        quote: AdviceIdentifierQuote,
    },
    UserExpression {
        #[serde(deserialize_with = "bounded_text::<_, MAX_ADVICE_EXPRESSION_BYTES>")]
        text: String,
    },
    UserValue {
        #[serde(deserialize_with = "bounded_text::<_, MAX_ADVICE_VALUE_BYTES>")]
        value: String,
        #[serde(default)]
        style: AdviceLiteralStyle,
    },
    RedactedIdentifier {
        sensitive: SensitiveKind,
    },
    RedactedValue,
}

impl DeferredAdvicePart {
    fn byte_len(&self) -> usize {
        match self {
            Self::Product { text } | Self::UserExpression { text } => text.len(),
            Self::SchemaObject { name, .. } => name.len(),
            Self::SensitiveIdentifier { value, .. } | Self::UserValue { value, .. } => value.len(),
            Self::ProductNumber { .. }
            | Self::ProductSize { .. }
            | Self::RedactedIdentifier { .. }
            | Self::RedactedValue => 0,
        }
    }
}

fn bounded_text<'de, D: Deserializer<'de>, const LIMIT: usize>(deserializer: D) -> Result<String, D::Error> {
    struct Text<const LIMIT: usize>;
    impl<const LIMIT: usize> Visitor<'_> for Text<LIMIT> {
        type Value = String;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "at most {LIMIT} bytes of advice SQL")
        }
        fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
            if value.len() > LIMIT {
                return Err(E::invalid_length(value.len(), &self));
            }
            Ok(value.to_owned())
        }
        fn visit_string<E: de::Error>(self, value: String) -> Result<String, E> {
            if value.len() > LIMIT {
                return Err(E::invalid_length(value.len(), &self));
            }
            Ok(value)
        }
    }
    deserializer.deserialize_str(Text::<LIMIT>)
}

struct BoundedParts(Vec<DeferredAdvicePart>);

impl<'de> Deserialize<'de> for BoundedParts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PartsVisitor;
        impl<'de> Visitor<'de> for PartsVisitor {
            type Value = BoundedParts;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded array of advice SQL parts")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let cap = seq.size_hint().unwrap_or(0);
                if cap > MAX_ADVICE_PARTS {
                    return Err(de::Error::custom("advice SQL exceeds part limit"));
                }
                let mut parts = Vec::with_capacity(cap);
                let mut remaining = MAX_ADVICE_TOTAL_BYTES;
                while parts.len() < MAX_ADVICE_PARTS {
                    let Some(part) = seq.next_element::<DeferredAdvicePart>()? else {
                        return Ok(BoundedParts(parts));
                    };
                    remaining = remaining
                        .checked_sub(part.byte_len())
                        .ok_or_else(|| de::Error::custom("advice SQL exceeds byte limit"))?;
                    parts.push(part);
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("advice SQL exceeds part limit"));
                }
                Ok(BoundedParts(parts))
            }
        }
        deserializer.deserialize_seq(PartsVisitor)
    }
}

impl TryFrom<DeferredAdviceSql> for AdviceSql {
    type Error = &'static str;

    fn try_from(wire: DeferredAdviceSql) -> Result<Self, Self::Error> {
        wire.parts.resolve(intern_for_active_read)
    }
}

impl DeferredAdviceSql {
    pub(crate) fn resolve(self, fragments: AdviceFragmentSet) -> Result<AdviceSql, &'static str> {
        self.parts.resolve(|text| fragments.intern(text))
    }
}

impl BoundedParts {
    fn resolve(self, intern: impl Fn(&str) -> Option<AdviceFragment>) -> Result<AdviceSql, &'static str> {
        let mut out = Vec::with_capacity(self.0.len());
        for part in self.0 {
            let resolved = match part {
                DeferredAdvicePart::Product { text } => {
                    let fragment = intern(&text).ok_or("unregistered or unscoped advice product fragment")?;
                    AdvicePart::fragment(fragment)
                }
                DeferredAdvicePart::ProductNumber { value } => AdvicePart::ProductNumber { value },
                DeferredAdvicePart::ProductSize { value, unit } => AdvicePart::ProductSize { value, unit },
                DeferredAdvicePart::SchemaObject { name, quote } => AdvicePart::SchemaObject { name, quote },
                DeferredAdvicePart::SensitiveIdentifier { sensitive, value, quote } => {
                    AdvicePart::SensitiveIdentifier { sensitive, value, quote }
                }
                DeferredAdvicePart::UserExpression { text } => AdvicePart::UserExpression { text },
                DeferredAdvicePart::UserValue { value, style } => AdvicePart::UserValue { value, style },
                DeferredAdvicePart::RedactedIdentifier { sensitive } => AdvicePart::RedactedIdentifier { sensitive },
                DeferredAdvicePart::RedactedValue => AdvicePart::RedactedValue,
            };
            out.push(resolved);
        }
        Ok(AdviceSql { parts: out })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SuggestionKind {
    Advice,
    Statement,
}

/// Differentiate absence from an explicit null, so a field from the wrong tag
/// never disappears during shape validation.
fn supplied<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuggestedFields {
    kind: SuggestionKind,
    #[serde(default, deserialize_with = "supplied")]
    parts: Option<BoundedParts>,
    #[serde(default, deserialize_with = "supplied")]
    text: Option<String>,
    #[serde(default, deserialize_with = "supplied")]
    source: Option<StatementSqlSource>,
    #[serde(default, deserialize_with = "supplied")]
    follow_up: Option<Option<AdviceSql>>,
}

pub(super) struct SuggestedWire(SuggestedFields);

impl<'de> Deserialize<'de> for SuggestedWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        object(deserializer).map(Self)
    }
}

impl TryFrom<SuggestedWire> for SuggestedSql {
    type Error = &'static str;

    fn try_from(SuggestedWire(wire): SuggestedWire) -> Result<Self, Self::Error> {
        match (wire.kind, wire.parts, wire.text, wire.source, wire.follow_up) {
            (SuggestionKind::Advice, Some(parts), None, None, None) => {
                parts.resolve(intern_for_active_read).map(Self::Advice)
            }
            (SuggestionKind::Statement, None, Some(text), Some(source), follow_up) => {
                Ok(Self::Statement { text, source, follow_up: follow_up.flatten() })
            }
            _ => Err("invalid suggested SQL shape"),
        }
    }
}
