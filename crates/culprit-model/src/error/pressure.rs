//! What a check of the server's load saw when it put off a read.
use crate::{
    Error, LimitedResource, MeasuredLoad, MeasurementScope,
    error_detail::CollectionStop,
    i18n::{Message, MessageValue},
    message,
};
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
    /// Reads wait at this value and above it. None if the server itself says that it has too little, with no number.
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

    /// Whether it says which load was too high. Otherwise nobody knows how high it was.
    pub fn is_known(&self) -> bool {
        self.load().is_some() && self.metric.is_some()
    }

    /// Whether it tells a reader nothing that `earlier` didn't. Two samples of a load that is above the same limit differ
    /// in their value and their age, and neither is news. A new field has to be decided here.
    pub fn repeats(&self, earlier: &Self) -> bool {
        let Self { scope, resource, metric, value, limit, sample_age_seconds } = self;
        (scope, resource, metric, limit) == (&earlier.scope, &earlier.resource, &earlier.metric, &earlier.limit)
            && value.is_some() == earlier.value.is_some()
            && sample_age_seconds.is_some() == earlier.sample_age_seconds.is_some()
    }

    /// The reading is above its limit, or it says too little to go on.
    pub fn refusal(self) -> Error {
        let stop = if self.is_known() { CollectionStop::Pressure } else { CollectionStop::PressureUnavailable };
        stop.error().with_pressure(self)
    }

    /// What was measured, or what is missing, for whoever asks why a read was put off.
    pub fn message(&self) -> Message {
        let scope = MessageValue::keyword(match self.scope {
            MeasurementScope::Database => "database",
            MeasurementScope::Pool => "pool",
            _ => "server",
        });
        let age = self.sample_age_seconds.map(|age| MessageValue::Duration(f64::from(age) * 1_000.0));
        let resource = MessageValue::keyword(self.resource.map_or("other", resource_word));
        // The name is the server's own word for a counter, never a text of its users.
        let metric = self.metric.as_deref().map(MessageValue::name);
        let known = match (metric, self.value) {
            (Some(metric), Some(value)) => match self.limit {
                Some(limit) => message!(
                    "collection.load.high",
                    resource = resource,
                    scope = scope,
                    metric = metric,
                    value = value,
                    limit = limit
                ),
                None => message!("collection.load.reported", resource = resource, scope = scope, metric = metric),
            },
            (Some(metric), None) => return message!("collection.load.no_value", metric = metric, scope = scope),
            (None, _) => {
                return match age {
                    Some(age) => message!("collection.load.old_sample", scope = scope, age = age),
                    None => message!("collection.load.no_sample", scope = scope),
                };
            }
        };
        // A check that asks the server itself has no older sample.
        let age = age.filter(|_| self.sample_age_seconds != Some(0));
        let age = age.map(|age| message!("collection.load.age", age = age));
        Message::paragraph(std::iter::once(known).chain(age).collect())
    }
}

fn resource_word(resource: LimitedResource) -> &'static str {
    match resource {
        LimitedResource::Cpu => "cpu",
        LimitedResource::ServerMemory => "memory",
        LimitedResource::Workers => "workers",
        LimitedResource::DataReads => "reads",
        LimitedResource::LogWrites => "log",
        LimitedResource::MemoryGrants => "grants",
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
