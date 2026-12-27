//! Exact native measurements and input pairing shared by captured and replayed records.
use crate::{
    Counter, NativeIdentity, Result,
    identity::MAX_NATIVE_QUALIFIERS,
    ids::valid_evidence_key as valid_key,
    time::{ObservationBounds, valid_reset},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod ratios;
pub use ratios::{
    CounterRatioGap, CounterRatioIssue, CounterRatioKind, CounterRatioSupport, MAX_NATIVE_COUNTER_RATIOS,
    NativeCounterRatio,
};

/// Largest integer through which every count is exactly representable in a binary64 workload.
pub const MAX_EXACT_COUNT: u64 = 1u64 << 53;

/// Largest count that no other integer is rounded to. The one after it can also be a count that lost its last digit.
pub const MAX_UNROUNDED_COUNT: u64 = MAX_EXACT_COUNT - 1;

/// Whether this number is a count, and can't be a rounded one.
pub fn is_unrounded_count(value: f64) -> bool {
    value.is_finite() && value >= 0.0 && value <= MAX_UNROUNDED_COUNT as f64 && value.fract() == 0.0
}

pub fn exact_count(value: &str) -> Option<u64> {
    Counter::from_native_decimal(value)?.exact_count()
}

/// A workload measurement must preserve all significant digits of the source count.
pub fn counter_number(set: &NativeCounterSet, key: &str) -> Option<f64> {
    set.counters.iter().find(|sample| sample.key == key)?.value.exact_real()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum MeasurementValue {
    /// Decimal wire encoding preserves integers above JavaScript's exact range.
    Integer(Counter),
    /// Some engines expose cumulative execution time as a fractional native number.
    Real(f64),
}
impl MeasurementValue {
    pub const fn count(value: u64) -> Self {
        Self::Integer(Counter::new(value))
    }

    pub fn integer(&self) -> Option<u64> {
        match self {
            Self::Integer(value) => Some(value.get()),
            Self::Real(_) => None,
        }
    }

    pub fn exact_real(&self) -> Option<f64> {
        match self {
            Self::Integer(value) => value.exact_count().map(|value| value as f64),
            Self::Real(value) => (value.is_finite() && *value >= 0.0).then_some(*value),
        }
    }

    /// For a time, a share or a rate, which nobody reads to the last digit. A count above the exact ones still has one.
    pub fn rounded(&self) -> f64 {
        match self {
            Self::Integer(value) => value.get() as f64,
            Self::Real(value) => *value,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Integer(_) => true,
            Self::Real(value) => value.is_finite() && *value >= 0.0,
        }
    }
}

/// The existing generic set ceiling also bounds each native performance-counter acquisition.
pub const MAX_NATIVE_COUNTERS: usize = 128;
pub const MAX_NATIVE_PROPERTY_BYTES: usize = 2048;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CounterNature {
    Cumulative,
    Gauge,
    /// The documented 64-bit native raw-fraction format, never a cooked ratio or independent rate.
    FractionNumerator,
    AverageNumerator,
    FractionBase,
    Unknown,
}

pub use crate::measurement::CounterUnit;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeCounterSample {
    pub key: String,
    pub value: MeasurementValue,
    pub unit: CounterUnit,
    pub nature: CounterNature,
    pub scope: crate::MeasurementScope,
    pub reset: crate::ResetMarker,
    pub native_object: String,
    pub native_name: String,
    /// None is a confirmed uninstanced counter; an unavailable identity cannot establish a row.
    pub native_instance: Option<String>,
    pub native_type: Option<String>,
}
impl NativeCounterSample {
    pub fn gauge(
        key: &str,
        value: u64,
        unit: CounterUnit,
        scope: crate::MeasurementScope,
        object: &str,
        name: &str,
    ) -> Self {
        Self {
            key: key.into(),
            value: MeasurementValue::count(value),
            unit,
            nature: CounterNature::Gauge,
            scope,
            reset: crate::ResetMarker::Unknown,
            native_object: object.into(),
            native_name: name.into(),
            native_instance: None,
            native_type: None,
        }
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.key)
            && self.value.is_valid()
            && !matches!(self.unit, CounterUnit::Pages { bytes_per_page: 0 })
            && valid_reset(&self.reset)
            && [&self.native_object, &self.native_name].into_iter().all(|value| valid_key(value))
            && [&self.native_instance, &self.native_type]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(valid_key))
            && (self.nature != CounterNature::Unknown || self.unit == CounterUnit::Unknown)
            && match self.nature {
                // These codes are the native Windows raw-fraction/base format, independent of engine identity.
                CounterNature::FractionNumerator => {
                    self.unit == CounterUnit::Count
                        && self.value.integer().is_some()
                        && self.native_type.as_deref() == Some("537003264")
                }
                CounterNature::AverageNumerator => {
                    self.unit != CounterUnit::Unknown
                        && self.value.integer().is_some()
                        && self.native_type.as_deref() == Some("1073874176")
                }
                CounterNature::FractionBase => {
                    self.unit == CounterUnit::Count
                        && self.value.integer().is_some()
                        && self.native_type.as_deref() == Some("1073939712")
                }
                _ => true,
            }
    }
}

/// One native object can expose many scalar measurements without multiplying observation identity or source rows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeCounterSet {
    pub identity: NativeIdentity,
    pub scope: crate::MeasurementScope,
    pub counters: Vec<NativeCounterSample>,
    /// Source-declared pairs from this one native read, never joined across objects or captures.
    pub ratios: Vec<NativeCounterRatio>,
    /// Exact rejected native ratio values remain evidence without becoming valid measurements.
    pub ratio_gaps: Vec<CounterRatioGap>,
    /// Bounded native labels and state codes, never SQL text or connection secrets.
    pub properties: std::collections::BTreeMap<String, String>,
}
impl NativeCounterSet {
    /// Find a measurement with this set's scope and the requested native identity and units.
    pub fn sample(
        &self,
        key: &str,
        object: &str,
        name: &str,
        unit: CounterUnit,
        nature: CounterNature,
    ) -> Option<&NativeCounterSample> {
        self.counters.iter().find(|sample| {
            sample.key == key
                && sample.native_object == object
                && sample.native_name == name
                && sample.scope == self.scope
                && sample.unit == unit
                && sample.nature == nature
        })
    }

    pub fn key(&self) -> Result<String> {
        self.identity.key()
    }
    pub fn is_valid(&self) -> bool {
        let mut keys = std::collections::BTreeSet::new();
        self.identity.is_valid()
            && self.counters.len() <= MAX_NATIVE_COUNTERS
            && self
                .counters
                .iter()
                .all(|counter| counter.is_valid() && counter.scope == self.scope && keys.insert(&counter.key))
            && self.properties.len() <= MAX_NATIVE_QUALIFIERS
            && self.properties.iter().all(|(name, value)| valid_key(name) && value.len() <= MAX_NATIVE_PROPERTY_BYTES)
            && ratios::valid(self)
            && (!self.counters.is_empty() || !self.properties.is_empty() || !self.ratio_gaps.is_empty())
    }
}

#[cfg(test)]
mod measurement_tests {
    use super::*;
    use serde_json::{from_value, json, to_value};

    #[test]
    fn native_integers_remain_exact_through_the_wire_without_rounding_a_workload() {
        for value in [0, MAX_EXACT_COUNT, MAX_EXACT_COUNT + 1, u64::MAX] {
            let count = MeasurementValue::count(value);
            let wire = json!({"kind": "integer", "value": value.to_string()});
            assert_eq!(to_value(&count).unwrap(), wire);
            assert_eq!(from_value::<MeasurementValue>(wire).unwrap().integer(), Some(value));
            assert_eq!(count.exact_real(), (value <= MAX_EXACT_COUNT).then_some(value as f64));
        }
        assert_eq!(MeasurementValue::Real(0.25).exact_real(), Some(0.25));
    }

    #[test]
    fn native_integers_refuse_ambiguous_spelling_signs_fractions_and_overflow_on_decode() {
        for value in [
            json!(""),
            json!("01"),
            json!("+1"),
            json!("-1"),
            json!("1.0"),
            json!(" 2"),
            json!("1e2"),
            json!("18446744073709551616"),
            json!(1),
            json!(false),
            json!(null),
        ] {
            let wire = json!({"kind": "integer", "value": value});
            assert!(from_value::<MeasurementValue>(wire).is_err(), "{value}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_is_whole_and_no_other_one_is_rounded_to_it() {
        assert!([0.0, 1.0, MAX_UNROUNDED_COUNT as f64].into_iter().all(is_unrounded_count));
        assert_eq!((MAX_EXACT_COUNT + 1) as f64, MAX_EXACT_COUNT as f64);
        assert!(![MAX_EXACT_COUNT as f64, -1.0, 0.5, f64::NAN, f64::INFINITY].into_iter().any(is_unrounded_count));
    }
}
