//! Exact controller sequence numbers. The wire always carries canonical positive decimal digits.
use culprit_model::{Counter, Error, Result, error_detail::DeliveryProblem};
use serde::{Deserialize, Serialize};
use std::fmt;
use ts_rs::TS;

#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners,
)]
#[engine_owners(api = culprit_model)]
#[serde(try_from = "Counter")]
#[ts(type = "string")]
pub struct EpisodeRevision(Counter);

impl EpisodeRevision {
    pub const FIRST: Self = Self(Counter::new(1));

    pub const fn get(self) -> u64 {
        self.0.get()
    }

    pub fn checked_next(self) -> Option<Self> {
        self.get().checked_add(1).map(|value| Self(Counter::new(value)))
    }

    pub fn previous(self) -> Option<Self> {
        (self != Self::FIRST).then(|| Self(Counter::new(self.get() - 1)))
    }

    /// Store cursors sort exact decimals by digit count, then their canonical spelling.
    pub fn decimal_digits(self) -> u32 {
        self.get().ilog10() + 1
    }
}

impl TryFrom<Counter> for EpisodeRevision {
    type Error = Error;

    fn try_from(value: Counter) -> Result<Self> {
        if value.get() == 0 {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(Self(value))
    }
}

impl std::str::FromStr for EpisodeRevision {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Counter::parse(value).map_err(|_| DeliveryProblem::Integrity.error())?.try_into()
    }
}

impl fmt::Display for EpisodeRevision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_canonical_revision_number_can_establish_a_predecessor() {
        for number in ["0", "+1", "01", " 1", "", "18446744073709551616"] {
            let error = number.parse::<EpisodeRevision>().unwrap_err();
            assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
            assert!(serde_json::from_value::<EpisodeRevision>(serde_json::json!(number)).is_err());
        }
        assert!(serde_json::from_str::<EpisodeRevision>("1").is_err());
        assert_eq!(EpisodeRevision::FIRST.previous(), None);
        let last = u64::MAX.to_string().parse::<EpisodeRevision>().unwrap();
        assert_eq!(last.checked_next(), None);
        assert_eq!(last.previous().unwrap().checked_next(), Some(last));
    }

    #[test]
    fn revision_wire_and_cursor_order_preserve_the_full_unsigned_range() {
        for value in [1, 9, 10, 99, 100, 9_007_199_254_740_993, u64::MAX] {
            let digits = value.to_string();
            let revision = digits.parse::<EpisodeRevision>().unwrap();
            assert_eq!(revision.get(), value);
            assert_eq!(revision.decimal_digits() as usize, digits.len());
            assert_eq!(serde_json::to_value(revision).unwrap(), digits);
            assert_eq!(serde_json::from_value::<EpisodeRevision>(digits.into()).unwrap(), revision);
        }
    }
}
