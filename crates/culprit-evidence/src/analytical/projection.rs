//! Typed projection checks compare every returned value with its expected projection, not an opaque source hash.
//! Digests are computed in Rust on both sides, independently of a query dialect's JSON or numeric formatting.
use chrono::{Datelike, SecondsFormat, Timelike};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

mod canonical;
#[cfg(test)]
mod tests;

pub(super) const MAX_COLUMN_BYTES: usize = 256 * 1024;
pub const PROJECTION_NORMALIZATION_VERSION: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScalarType {
    String,
    Bool,
    Long,
    ExactCounter,
    Real,
    Timestamp,
    JsonContainer,
}
impl ScalarType {
    pub fn source(self, value: &Value, nullable: bool) -> Result<Value> {
        self.normalize(value, nullable, false)
    }
    pub fn returned(self, value: &Value, nullable: bool) -> Result<Value> {
        self.normalize(value, nullable, true)
    }
    fn normalize(self, value: &Value, nullable: bool, returned: bool) -> Result<Value> {
        if value.is_null() {
            return if nullable {
                Ok(Value::Null)
            } else {
                Err(locate_error!(invalid(), "evidence.scalar_projection.required_value"))
            };
        }
        match self {
            Self::String => value
                .as_str()
                .filter(|text| text.len() <= MAX_COLUMN_BYTES)
                .map(|text| Value::String(text.into()))
                .ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.string")),
            Self::Bool => value
                .as_bool()
                .map(Value::Bool)
                .ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.boolean")),
            Self::Long => {
                let integer = value
                    .as_i64()
                    .or_else(|| value.as_str()?.parse::<i64>().ok())
                    .ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.integer"))?;
                Ok(Value::from(integer))
            }
            Self::ExactCounter => {
                let text = value
                    .as_str()
                    .ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.exact_counter_text"))?;
                canonical::counter(text).map(Value::String)
            }
            Self::Real => {
                let real = value
                    .as_f64()
                    .filter(|value| value.is_finite())
                    .ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.finite_real"))?;
                Ok(Value::from(if real == 0.0 { 0.0 } else { real }))
            }
            Self::Timestamp => timestamp(value),
            Self::JsonContainer => {
                let parsed;
                let value = if returned {
                    let text = value
                        .as_str()
                        .ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.returned_json_text"))?;
                    if text.len() > MAX_COLUMN_BYTES {
                        return Err(locate_error!(DeliveryProblem::Capacity.error()));
                    }
                    parsed = serde_json::from_str::<Value>(text)
                        .map_err(|_| locate_error!(invalid(), "evidence.scalar_projection.returned_json_parse"))?;
                    &parsed
                } else {
                    value
                };
                if !(value.is_object() || value.is_array()) {
                    return Err(locate_error!(invalid(), "evidence.scalar_projection.json_container"));
                }
                if serde_json::to_vec(value)
                    .map_err(|_| locate_error!(invalid(), "evidence.scalar_projection.json_serialize"))?
                    .len()
                    > MAX_COLUMN_BYTES
                {
                    return Err(locate_error!(DeliveryProblem::Capacity.error()));
                }
                Ok(value.clone())
            }
        }
    }
}
fn timestamp(value: &Value) -> Result<Value> {
    let value = value.as_str().ok_or_else(|| locate_error!(invalid(), "evidence.scalar_projection.timestamp_text"))?;
    let date = chrono::DateTime::parse_from_rfc3339(value)
        .map_err(|_| locate_error!(invalid(), "evidence.scalar_projection.timestamp_parse"))?
        .with_timezone(&chrono::Utc);
    if !(1..=9999).contains(&date.year()) || date.nanosecond() >= 1_000_000_000 {
        return Err(locate_error!(invalid(), "evidence.scalar_projection.timestamp_range"));
    }
    Ok(Value::String(date.to_rfc3339_opts(SecondsFormat::Nanos, true)))
}
/// The schema fixes column order and types before this function is called. Include that schema's digest separately
/// in the immutable projection-index key; a schema change cannot adopt an earlier index.
pub fn digest(values: &[Value]) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(PROJECTION_NORMALIZATION_VERSION.to_be_bytes());
    canonical::append_array(values, &mut hash)?;
    Ok(hash.finalize().into())
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
