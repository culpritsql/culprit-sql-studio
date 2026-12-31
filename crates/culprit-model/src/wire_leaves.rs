//! Bounded wire leaves used by saved evidence.

use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Error, Result, t};

/// The longest text read as a moment.
pub const MAX_INSTANT_BYTES: usize = 64;

/// The moment an RFC 3339 text with any offset names, to the nanosecond. This file is the only one that reads the format.
pub fn parse_utc_instant(value: &str) -> Result<DateTime<Utc>> {
    parse_instant(value).map(|time| time.with_timezone(&Utc))
}

/// The same for a record that promises UTC: another offset is an error in the record, not something to convert.
pub fn parse_zero_offset(value: &str) -> Result<DateTime<Utc>> {
    let time = parse_instant(value)?;
    if time.offset().local_minus_utc() != 0 {
        return Err(Error::invalid(t!("collection.invalid_source")));
    }
    Ok(time.with_timezone(&Utc))
}

/// Whether a clock is short enough to read and no finer than a nanosecond, which Chrono would cut off silently.
pub(crate) fn fits_an_instant(value: &str) -> bool {
    const NANOSECOND_DIGITS: usize = 9;
    value.len() <= MAX_INSTANT_BYTES
        && value.split_once('.').is_none_or(|(_, fraction)| {
            fraction.bytes().take_while(u8::is_ascii_digit).skip(NANOSECOND_DIGITS).all(|digit| digit == b'0')
        })
}

fn parse_instant(value: &str) -> Result<DateTime<FixedOffset>> {
    if !fits_an_instant(value) {
        return Err(Error::invalid(t!("collection.invalid_source")));
    }
    DateTime::parse_from_rfc3339(value)
        .ok()
        // Chrono keeps second 60 as extra nanoseconds, which no engine sends and which sorts oddly.
        .filter(|time| time.timestamp_subsec_nanos() < 1_000_000_000)
        .ok_or_else(|| Error::invalid(t!("collection.invalid_source")))
}

/// A UTC moment. It is equal, sorted and hashed as the moment, whatever its text looks like. The text stays as the
/// source sent it, so the text and its digest can differ between two equal moments. An identity needs [`Self::canonical`].
#[derive(Clone, Debug, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
#[serde(try_from = "String")]
#[ts(type = "string")]
pub struct UtcInstant {
    moment: DateTime<Utc>,
    text: String,
}

impl UtcInstant {
    pub fn parse(value: &str) -> Result<Self> {
        value.to_owned().try_into()
    }

    pub fn from_datetime(time: DateTime<Utc>) -> Result<Self> {
        time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true).try_into()
    }

    pub fn datetime(&self) -> DateTime<Utc> {
        self.moment
    }

    /// Whole milliseconds since 1970. What is left of the last one is cut off.
    pub fn millis(&self) -> i64 {
        self.moment.timestamp_millis()
    }

    pub fn from_millis(millis: i64) -> Result<Self> {
        let time = DateTime::from_timestamp_millis(millis);
        Self::from_datetime(
            time.ok_or_else(|| crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()))?,
        )
    }

    pub fn epoch_seconds(&self) -> f64 {
        crate::time::seconds(self.moment)
    }

    /// The one spelling every source's text for this moment shares, with all nine decimals.
    pub fn canonical(&self) -> String {
        self.moment.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
    }

    /// The source's own spelling. Compare the moments, not this.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn into_string(self) -> String {
        self.text
    }
}

impl PartialEq for UtcInstant {
    fn eq(&self, other: &Self) -> bool {
        self.moment == other.moment
    }
}

impl Eq for UtcInstant {}

impl PartialOrd for UtcInstant {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for UtcInstant {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.moment.cmp(&other.moment)
    }
}

impl std::hash::Hash for UtcInstant {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.moment.hash(state);
    }
}

impl Serialize for UtcInstant {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl std::fmt::Display for UtcInstant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl TryFrom<String> for UtcInstant {
    type Error = Error;

    fn try_from(text: String) -> Result<Self> {
        Ok(Self { moment: parse_utc_instant(&text)?, text })
    }
}

impl From<UtcInstant> for String {
    fn from(value: UtcInstant) -> Self {
        value.text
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
    fn utc_instants_keep_the_wire_spelling_and_reject_invalid_or_overprecise_text() {
        let instant = UtcInstant::parse("2026-01-02T03:04:05.000000001+02:00").unwrap();
        assert_eq!(instant.as_str(), "2026-01-02T03:04:05.000000001+02:00");
        assert_eq!(instant.canonical(), "2026-01-02T01:04:05.000000001Z");
        assert_eq!(instant.datetime(), parse_utc_instant("2026-01-02T01:04:05.000000001Z").unwrap());
        let json = serde_json::to_string(&instant).unwrap();
        assert_eq!(json, r#""2026-01-02T03:04:05.000000001+02:00""#);
        assert_eq!(serde_json::from_str::<UtcInstant>(&json).unwrap().as_str(), instant.as_str());
        for bad in [
            "",
            "2026-02-31T00:00:00Z",
            "2026-01-02T01:04:05",
            "2026-01-02T01:04:05.0000000001Z",
            "2026-06-30T23:59:60Z",
            &format!("2026-01-02T01:04:05.{}Z", "0".repeat(50)),
        ] {
            assert!(UtcInstant::parse(bad).is_err(), "{bad}");
            assert!(serde_json::from_value::<UtcInstant>(serde_json::json!(bad)).is_err(), "{bad}");
        }
    }

    /// The spellings are what the engines send: no fraction or six digits from MySQL and PostgreSQL, seven from SQL
    /// Server, three from SQLite, and nine from our own clocks.
    #[test]
    fn utc_instants_compare_sort_and_hash_as_moments_not_as_text() {
        let at = |text| UtcInstant::parse(text).unwrap();
        let spellings = [
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.000Z",
            "2026-01-02T03:04:05.000000Z",
            "2026-01-02T03:04:05.0000000Z",
            "2026-01-02T03:04:05+00:00",
            "2026-01-02T05:04:05+02:00",
            "2026-01-01T21:34:05-05:30",
        ];
        for text in spellings {
            assert_eq!(at(text), at(spellings[0]), "{text}");
            assert_eq!(at(text).canonical(), "2026-01-02T03:04:05.000000000Z", "{text}");
        }
        assert_eq!(spellings.map(at).into_iter().collect::<std::collections::HashSet<_>>().len(), 1);
        assert_eq!(spellings.map(at).into_iter().collect::<std::collections::BTreeSet<_>>().len(), 1);

        // Later and later moments whose text sorts exactly the other way round.
        let rising = [
            "2026-01-02T05:04:04.9+02:00",
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.1234567Z",
            "2026-01-02T03:04:05.123456789Z",
            "2026-01-01T21:34:05.5-05:30",
        ];
        assert!(rising.is_sorted_by(|earlier, later| earlier > later), "the text order is wrong on purpose");
        let mut sorted = rising.map(at);
        sorted.reverse();
        sorted.sort();
        assert_eq!(sorted.each_ref().map(UtcInstant::as_str), rising);
    }

    #[test]
    fn a_record_that_promises_utc_cannot_carry_another_offset() {
        let moment = parse_utc_instant("2026-01-02T03:04:05.25Z").unwrap();
        for utc in ["2026-01-02T03:04:05.25Z", "2026-01-02T03:04:05.250+00:00"] {
            assert_eq!(parse_zero_offset(utc).unwrap(), moment, "{utc}");
        }
        assert_eq!(parse_utc_instant("2026-01-02T05:04:05.25+02:00").unwrap(), moment);
        for other in ["2026-01-02T05:04:05.25+02:00", "2026-01-02T03:04:05.25", "2026-01-02T03:04:60Z"] {
            assert!(parse_zero_offset(other).is_err(), "{other}");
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
