//! What a check of the server's load saw when it put off a read.
use crate::{Error, LimitedResource, MeasuredLoad, MeasurementScope, error_detail::CollectionStop};
use serde::{Deserialize, Deserializer, Serialize};
use ts_rs::TS;

/// The one measurement that decided. A number the source didn't give stays missing and never becomes zero.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct PressureReading {
    /// Whose load it is. A busy server can put off reads of an idle database.
    pub scope: MeasurementScope,
    /// What there is too little of. None if the source didn't measure that, so it can be anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resource: Option<LimitedResource>,
    /// The source's own name for it. None when there was no usable sample.
    #[serde(default, deserialize_with = "reported_name", skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub metric: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub value: Option<f64>,
    /// Reads wait at this value and above it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sample_age_seconds: Option<u32>,
}

impl PressureReading {
    /// There was no sample, or it was too old to say anything about the load now.
    pub fn without_sample(scope: MeasurementScope, sample_age_seconds: Option<u32>) -> Self {
        Self { scope, resource: None, metric: None, value: None, limit: None, sample_age_seconds }
    }

    /// Whose load was too high, and of what. None if nobody knows that.
    pub fn load(&self) -> Option<MeasuredLoad> {
        self.value?;
        self.resource.map(|resource| MeasuredLoad { scope: self.scope, resource })
    }

    /// The reading is above its limit, or it says too little to go on.
    pub fn refusal(self) -> Error {
        let known = self.load().is_some() && self.metric.is_some();
        let stop = if known { CollectionStop::Pressure } else { CollectionStop::PressureUnavailable };
        stop.error().with_pressure(self)
    }
}

/// Fleet events are a wire boundary. Anything that can't be the name of a counter becomes unknown.
fn reported_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    const MAX_BYTES: usize = 64;
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
    let name = Option::<String>::deserialize(deserializer)?;
    Ok(name.filter(|name| !name.is_empty() && name.len() <= MAX_BYTES && name.bytes().all(plain)))
}

#[cfg(test)]
mod tests;
