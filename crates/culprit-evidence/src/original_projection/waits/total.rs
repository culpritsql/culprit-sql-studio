//! Accumulate exact native integers before unit conversion. A failed addition can
//! weaken coverage but cannot erase a larger, independently observed lower bound.
use culprit_model::{
    native_counters::{MAX_EXACT_COUNT, exact_count},
    runtime_measurement::{MeasurementValue, RuntimeMetricUnit},
    waits::WaitSum,
};

#[derive(Default)]
pub(super) struct WaitTotal {
    units: Vec<TimeUnitTotal>,
    observed_ms: f64,
}

impl WaitTotal {
    pub(super) fn observed_ms(&self) -> f64 {
        self.observed_ms
    }

    pub(super) fn add(&mut self, value: &MeasurementValue, unit: RuntimeMetricUnit) -> bool {
        let Some(fragment) = TimeUnitTotal::from_native(unit, value) else { return false };
        let Some(fragment_ms) = fragment.milliseconds() else { return false };
        if let Some(total) = self.with_fragment(fragment, fragment_ms) {
            *self = total;
            return true;
        }
        if fragment_ms > self.observed_ms {
            self.units.clear();
            self.units.push(fragment);
            self.observed_ms = fragment_ms;
        }
        false
    }

    fn with_fragment(&self, fragment: TimeUnitTotal, fragment_ms: f64) -> Option<Self> {
        let mut units = self.units.clone();
        if let Some(total) = units.iter_mut().find(|total| total.unit == fragment.unit) {
            total.integer = total.integer.checked_add(fragment.integer).filter(|sum| *sum <= MAX_EXACT_COUNT)?;
            total.real = WaitSum::combine(total.real, fragment.real).measured()?;
        } else {
            units.push(fragment);
        }
        let observed_ms =
            units.iter().try_fold(0.0, |sum, total| WaitSum::combine(sum, total.milliseconds()?).measured())?;
        let observed_ms = WaitSum::from_converted_total(self.observed_ms, fragment_ms, observed_ms).measured()?;
        Some(Self { units, observed_ms })
    }
}

#[derive(Clone, Copy)]
struct TimeUnitTotal {
    unit: RuntimeMetricUnit,
    integer: u64,
    real: f64,
}

impl TimeUnitTotal {
    fn from_native(unit: RuntimeMetricUnit, value: &MeasurementValue) -> Option<Self> {
        let (integer, real) = match value {
            MeasurementValue::Integer(value) => (exact_count(value)?, 0.0),
            MeasurementValue::Real(value) => (0, *value),
        };
        Some(Self { unit, integer, real })
    }

    fn milliseconds(&self) -> Option<f64> {
        self.unit.milliseconds(WaitSum::combine(self.integer as f64, self.real).measured()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RuntimeMetricUnit::{Milliseconds, Seconds};

    #[test]
    fn inexact_wait_fragments_preserve_the_strongest_observation_in_either_order() {
        let large = MAX_EXACT_COUNT as f64;
        for (small, big) in [
            (
                (MeasurementValue::Integer("1".into()), Milliseconds),
                (MeasurementValue::Integer(MAX_EXACT_COUNT.to_string()), Milliseconds),
            ),
            (
                (MeasurementValue::Real(1.0), Milliseconds),
                (MeasurementValue::Integer(MAX_EXACT_COUNT.to_string()), Milliseconds),
            ),
            ((MeasurementValue::Real(0.001), Seconds), (MeasurementValue::Real(large), Milliseconds)),
        ] {
            for (first, second) in [(&small, &big), (&big, &small)] {
                let mut total = WaitTotal::default();
                assert!(total.add(&first.0, first.1));
                assert!(!total.add(&second.0, second.1));
                assert_eq!(total.observed_ms(), large);
            }
        }
    }

    #[test]
    fn converting_an_exact_native_sum_cannot_erase_a_positive_wait_fragment() {
        let unit = RuntimeMetricUnit::Nanoseconds;
        let large = MAX_EXACT_COUNT - 1;
        let observed = unit.milliseconds(large as f64).unwrap();
        assert_eq!(unit.milliseconds(MAX_EXACT_COUNT as f64), Some(observed));
        for [first, second] in [[large, 1], [1, large]] {
            let mut total = WaitTotal::default();
            assert!(total.add(&MeasurementValue::Integer(first.to_string()), unit));
            assert!(!total.add(&MeasurementValue::Integer(second.to_string()), unit));
            assert_eq!(total.observed_ms(), observed);
        }
    }

    #[test]
    fn unsupported_wait_values_do_not_remove_supported_subtotals() {
        let mut total = WaitTotal::default();
        assert!(total.add(&MeasurementValue::Integer("0".into()), Milliseconds));
        assert!(total.add(&MeasurementValue::Real(0.25), Seconds));
        assert!(!total.add(&MeasurementValue::Real(f64::MAX), Seconds));
        assert!(!total.add(&MeasurementValue::Integer((MAX_EXACT_COUNT + 1).to_string()), Milliseconds));
        assert_eq!(total.observed_ms(), 250.0);
        assert!(total.add(&MeasurementValue::Real(0.5), Milliseconds));
        assert_eq!(total.observed_ms(), 250.5);
    }
}
