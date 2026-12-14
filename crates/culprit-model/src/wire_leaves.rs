//! Bounded wire leaves used by saved evidence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Error, Result, t};

/// Parse a bounded RFC 3339 instant without losing subsecond precision.
pub fn parse_utc_instant(value: &str) -> Result<DateTime<Utc>> {
    const MAX_INSTANT_BYTES: usize = 64;
    const NANOSECOND_DIGITS: usize = 9;
    if value.len() > MAX_INSTANT_BYTES
        || value.split_once('.').is_some_and(|(_, fraction)| {
            fraction.bytes().take_while(u8::is_ascii_digit).skip(NANOSECOND_DIGITS).any(|digit| digit != b'0')
        })
    {
        return Err(Error::invalid(t!("collection.invalid_source")));
    }
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| Error::invalid(t!("collection.invalid_source")))
}

/// RFC 3339 at supported precision. Preserve the observed spelling on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(try_from = "String")]
#[ts(type = "string")]
pub struct UtcInstant(String);

impl UtcInstant {
    pub fn parse(value: &str) -> Result<Self> {
        parse_utc_instant(value)?;
        Ok(Self(value.to_owned()))
    }

    pub fn from_datetime(time: DateTime<Utc>) -> Result<Self> {
        Self::parse(&time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
    }

    pub fn datetime(&self) -> DateTime<Utc> {
        parse_utc_instant(&self.0).expect("UtcInstant invariant")
    }

    pub fn epoch_seconds(&self) -> f64 {
        let dt = self.datetime();
        dt.timestamp() as f64 + f64::from(dt.timestamp_subsec_nanos()) / 1_000_000_000.0
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl std::ops::Deref for UtcInstant {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for UtcInstant {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::borrow::Borrow<str> for UtcInstant {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for UtcInstant {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<str> for UtcInstant {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<String> for UtcInstant {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<UtcInstant> for String {
    fn eq(&self, other: &UtcInstant) -> bool {
        self.as_str() == other.as_str()
    }
}

impl std::fmt::Display for UtcInstant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for UtcInstant {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        parse_utc_instant(&value)?;
        Ok(Self(value))
    }
}

impl From<UtcInstant> for String {
    fn from(value: UtcInstant) -> Self {
        value.0
    }
}

/// Canonical lowercase SHA-256 identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(try_from = "String")]
#[ts(rename = "Sha256Digest", type = "string")]
pub struct Digest(String);

impl Digest {
    pub fn sha256(bytes: &[u8]) -> Self {
        use sha2::{Digest as _, Sha256};
        Self::from_sha256(Sha256::digest(bytes))
    }

    pub(crate) fn from_sha256(hash: sha2::digest::Output<sha2::Sha256>) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(hash.len() * 2);
        for byte in hash {
            encoded.push(HEX[usize::from(byte >> 4)] as char);
            encoded.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        Self(encoded)
    }

    pub fn parse(value: &str) -> Result<Self> {
        if !valid_digest(value) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl std::ops::Deref for Digest {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Digest {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::borrow::Borrow<str> for Digest {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for Digest {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<str> for Digest {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<String> for Digest {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<Digest> for String {
    fn eq(&self, other: &Digest) -> bool {
        self.as_str() == other.as_str()
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for Digest {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        if !valid_digest(&value) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Ok(Self(value))
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.0
    }
}

pub fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// An exact unsigned count. Decimal string encoding preserves all 64 bits for every consumer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
#[engine_owners(api = crate)]
pub struct Counter(u64);

impl Counter {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    /// Restrict conversions to the contiguous range of integers representable by binary64.
    pub fn exact_count(self) -> Option<u64> {
        (self.0 <= crate::native_counters::MAX_EXACT_COUNT).then_some(self.0)
    }

    pub fn from_i64(value: i64) -> Option<Self> {
        u64::try_from(value).ok().map(Self)
    }

    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > 1 && value.starts_with('0') {
            return Err(crate::invalid_source());
        }
        Self::from_native_decimal(value).ok_or_else(crate::invalid_source)
    }

    /// Exact canonical decimal for a nonnegative counter stored as a signed SQL BIGINT.
    pub fn parse_i64(value: &str) -> Option<i64> {
        Self::parse(value).ok()?.as_i64()
    }

    /// None when the count exceeds the range of a signed SQL BIGINT.
    pub fn as_i64(self) -> Option<i64> {
        self.get().try_into().ok()
    }

    /// Native unsigned readings may include leading zeroes. The portable wire uses canonical decimal.
    pub fn from_native_decimal(value: &str) -> Option<Self> {
        const MAX_DECIMAL_BYTES: usize = 20;
        if value.len() > MAX_DECIMAL_BYTES || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        value.parse::<u64>().ok().map(Self)
    }
}

impl TryFrom<String> for Counter {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<Counter> for String {
    fn from(value: Counter) -> Self {
        value.get().to_string()
    }
}

impl std::fmt::Display for Counter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod counter_tests {
    use super::*;

    #[test]
    fn exact_counters_use_canonical_decimal_strings() {
        for (value, json) in [(0, r#""0""#), (u64::MAX, r#""18446744073709551615""#)] {
            let counter = Counter::new(value);
            assert_eq!(serde_json::to_string(&counter).unwrap(), json);
            assert_eq!(serde_json::from_str::<Counter>(json).unwrap(), counter);
            assert_eq!(counter.to_string(), value.to_string());
        }
        assert_eq!(Counter::from_i64(0), Some(Counter::new(0)));
        assert_eq!(Counter::from_i64(i64::MAX), Some(Counter::new(i64::MAX as u64)));
        assert_eq!(Counter::from_i64(-1), None);
        for json in ["0", r#""""#, r#""01""#, r#""+1""#, r#""-1""#, r#""18446744073709551616""#] {
            assert!(serde_json::from_str::<Counter>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn digests_enforce_canonical_lowercase_sha256_on_construction_and_wire() {
        let hashed = Digest::sha256(b"culprit");
        assert_eq!(hashed.len(), 64);
        let json = serde_json::to_string(&hashed).unwrap();
        assert_eq!(serde_json::from_str::<Digest>(&json).unwrap(), hashed);
        assert_eq!(Digest::parse(&hashed).unwrap(), hashed);
        for bad in ["", &"0".repeat(63), &"0".repeat(65), &"A".repeat(64), &"g".repeat(64)] {
            assert!(Digest::parse(bad).is_err(), "{bad}");
            assert!(serde_json::from_value::<Digest>(serde_json::json!(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn utc_instants_preserve_wire_spelling_and_reject_invalid_or_overprecise_inputs() {
        let instant = UtcInstant::parse("2026-01-02T03:04:05.000000001+02:00").unwrap();
        assert_eq!(instant.as_str(), "2026-01-02T03:04:05.000000001+02:00");
        assert_eq!(instant.datetime(), parse_utc_instant("2026-01-02T01:04:05.000000001Z").unwrap());
        let json = serde_json::to_string(&instant).unwrap();
        assert_eq!(serde_json::from_str::<UtcInstant>(&json).unwrap(), instant);
        let round = UtcInstant::from_datetime(instant.datetime()).unwrap();
        assert_eq!(round.datetime(), instant.datetime());
        for bad in [
            "",
            "2026-02-31T00:00:00Z",
            "2026-01-02T01:04:05",
            "2026-01-02T01:04:05.0000000001Z",
            &format!("2026-01-02T01:04:05.{}Z", "0".repeat(50)),
        ] {
            assert!(UtcInstant::parse(bad).is_err(), "{bad}");
            assert!(serde_json::from_value::<UtcInstant>(serde_json::json!(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn utc_instant_from_datetime_rejects_out_of_range_years_without_panicking() {
        use chrono::{NaiveDate, TimeZone};

        let year_neg = Utc.from_utc_datetime(&NaiveDate::from_ymd_opt(-1, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap());
        let year_10000 =
            Utc.from_utc_datetime(&NaiveDate::from_ymd_opt(10_000, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap());
        for out_of_range in [DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC, year_neg, year_10000] {
            assert!(UtcInstant::from_datetime(out_of_range).is_err(), "{out_of_range:?}");
        }
        let year_zero = Utc.from_utc_datetime(&NaiveDate::from_ymd_opt(0, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap());
        let year_max = Utc.from_utc_datetime(
            &NaiveDate::from_ymd_opt(9999, 12, 31).unwrap().and_hms_nano_opt(23, 59, 59, 999_999_999).unwrap(),
        );
        for valid in [year_zero, year_max] {
            let instant = UtcInstant::from_datetime(valid).unwrap();
            assert_eq!(instant.datetime(), valid);
        }
    }
}
