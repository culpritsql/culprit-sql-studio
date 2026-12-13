//! A source declares native category meaning once; a consumer never guesses it from an engine or source name.
use crate::valid_key;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};
use ts_rs::TS;

pub mod counters;
mod rules;
pub mod snapshot;
pub use rules::WaitRules;

pub const MAX_NATIVE_WAIT_CATEGORIES: usize = 256;
pub const MAX_NATIVE_WAIT_CATEGORY_BYTES: usize = 128;
pub const MAX_NATIVE_WAIT_NAME_BYTES: usize = 256;

use culprit_model::waits::{WaitClass, WaitMechanism};

/// A native nonzero counter row. Absence does not establish an observed zero or an unchanged reset epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WaitCounterObservation {
    pub mechanism: Option<WaitMechanism>,
    pub source: String,
    pub wait_type: String,
    pub scope: culprit_model::MeasurementScope,
    pub reset: culprit_model::ResetMarker,
    pub waiting_tasks_count: String,
    pub wait_time_ms: String,
    pub signal_wait_time_ms: String,
    pub max_wait_time_ms: String,
}
impl WaitCounterObservation {
    pub fn matches_mechanism(&self, rules: &WaitRules) -> bool {
        self.mechanism == rules.mechanism(&self.wait_type)
    }

    /// Resource waiting is the checked difference of this original row's millisecond totals. A contradictory
    /// native point remains inspectable; neither input is clamped or replaced with a synthetic zero.
    pub fn resource_wait_time_ms(&self) -> Option<String> {
        let values = self.checked_counts()?;
        values.wait_ms.checked_sub(values.signal_wait_ms).map(|value| value.to_string())
    }

    pub fn is_valid(&self) -> bool {
        self.checked_counts().is_some()
    }

    pub fn checked_counts(&self) -> Option<counters::WaitCounterValues> {
        if !valid_key(&self.source) || !valid_key(&self.wait_type) || !culprit_model::time::valid_reset(&self.reset) {
            return None;
        }
        let count = |value: &str| culprit_model::Counter::from_native_decimal(value).map(culprit_model::Counter::get);
        Some(counters::WaitCounterValues {
            waiting_tasks: count(&self.waiting_tasks_count)?,
            wait_ms: count(&self.wait_time_ms)?,
            signal_wait_ms: count(&self.signal_wait_time_ms)?,
            max_wait_ms: count(&self.max_wait_time_ms)?,
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(rename_all = "kebab-case")]
pub enum WaitCaptureState {
    Enabled,
    Disabled,
    Unavailable,
}

/// Current capture mode does not establish whether a historical interval retained its complete wait population.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum WaitCaptureCoverage {
    Unverified,
    /// The source establishes capture over this interval and measurement population. Readback still needs proof.
    Qualified,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "class", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum WaitDisposition {
    Analyze(WaitClass),
    Ignore,
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct NativeWaitMeaning {
    /// A native technical name, not a localized label and never an individual wait type inferred from a category.
    pub native_name: String,
    pub disposition: WaitDisposition,
}
impl NativeWaitMeaning {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.native_name) && self.native_name.len() <= MAX_NATIVE_WAIT_NAME_BYTES
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryWaitSemantics {
    pub capture: WaitCaptureState,
    pub coverage: WaitCaptureCoverage,
    /// Exact source-native IDs. An absent entry has unknown meaning, never the analytical Other class.
    #[serde(deserialize_with = "deserialize_categories")]
    pub categories: BTreeMap<String, NativeWaitMeaning>,
}
impl QueryWaitSemantics {
    pub fn is_valid(&self) -> bool {
        self.categories.len() <= MAX_NATIVE_WAIT_CATEGORIES
            && (self.capture != WaitCaptureState::Enabled || !self.categories.is_empty())
            && self.categories.iter().all(|(id, meaning)| valid_category_id(id) && meaning.is_valid())
    }
}

fn valid_category_id(id: &str) -> bool {
    valid_key(id) && id.len() <= MAX_NATIVE_WAIT_CATEGORY_BYTES
}

/// Reject duplicate IDs and excess entries during decoding, before a map can erase a conflicting declaration.
fn deserialize_categories<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, NativeWaitMeaning>, D::Error> {
    struct Categories;
    impl<'de> Visitor<'de> for Categories {
        type Value = BTreeMap<String, NativeWaitMeaning>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded dictionary of distinct native wait categories")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> std::result::Result<Self::Value, A::Error> {
            let mut categories = BTreeMap::new();
            while let Some(id) = input.next_key::<String>()? {
                if categories.len() == MAX_NATIVE_WAIT_CATEGORIES || !valid_category_id(&id) {
                    return Err(serde::de::Error::custom("invalid or duplicate native wait category"));
                }
                let std::collections::btree_map::Entry::Vacant(entry) = categories.entry(id) else {
                    return Err(serde::de::Error::custom("duplicate native wait category"));
                };
                let meaning = input.next_value::<NativeWaitMeaning>()?;
                if !meaning.is_valid() {
                    return Err(serde::de::Error::custom("invalid native wait name"));
                }
                entry.insert(meaning);
            }
            Ok(categories)
        }
    }
    deserializer.deserialize_map(Categories)
}

#[cfg(test)]
mod tests;
