pub(super) use culprit_model::plan::digest;
use culprit_model::{Result, parse_utc_instant};

pub(super) fn valid_local_time(at: &str) -> bool {
    at.len() <= 64 && chrono::NaiveDateTime::parse_from_str(at, "%Y-%m-%dT%H:%M:%S%.f").is_ok()
}

pub(super) fn unsigned_decimal(value: &str) -> bool {
    value.len() <= 20 && value.parse::<u64>().is_ok_and(|number| number.to_string() == value)
}

pub fn canonical_time(value: &str) -> Result<String> {
    parse_utc_instant(value).map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

pub(super) fn valid_utc_instant(value: &str) -> bool {
    parse_utc_instant(value).is_ok()
}
