//! One bounded workload window (`1m..=90d`) and bounded lookback (`--since`) parser shared by all front doors
//! and Workspace services.
//!
//! Policy for `0`, negative, non-finite, or `> 90` days:
//! - Every front door and every input form (`window`, `window_days`, `window_minutes`, `since`, Workspace reporting,
//!   and provider reads) rejects out-of-range values with a typed error. Nothing is clamped silently.

use culprit_core::Error;
pub use culprit_model::window::{MAX_WINDOW_DAYS, MAX_WINDOW_MINUTES, MIN_WINDOW_MINUTES, MINUTES_PER_DAY};

/// Shortest accepted `--since` lookback in hours: 1 minute (`1/60` hour).
pub const MIN_SINCE_HOURS: f64 = (MIN_WINDOW_MINUTES as f64) / 60.0;
/// Longest accepted `--since` lookback in hours: 90 days (`2160.0` hours).
pub const MAX_SINCE_HOURS: f64 = (MAX_WINDOW_DAYS as f64) * 24.0;
/// Shortest accepted live wait sample duration in seconds.
pub const MIN_WAIT_SAMPLE_SECONDS: u32 = 1;
/// Longest accepted live wait sample duration in seconds on local/CLI/desktop surfaces.
pub const MAX_WAIT_SAMPLE_SECONDS: u32 = 60;
/// Longest accepted live wait sample duration in seconds on MCP agent surfaces.
pub const MAX_AGENT_WAIT_SAMPLE_SECONDS: u32 = 30;

/// A workload history window guaranteed to lie within `MIN_WINDOW_MINUTES..=MAX_WINDOW_MINUTES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowMinutes(u32);

impl WindowMinutes {
    /// Validate a raw minute count in `1..=MAX_WINDOW_MINUTES`, returning the same localized error as text input.
    pub fn from_minutes(minutes: u32) -> Result<Self, String> {
        if (MIN_WINDOW_MINUTES..=MAX_WINDOW_MINUTES).contains(&minutes) {
            return Ok(Self(minutes));
        }
        culprit_model::window::parse_window_redacted(&format!("{minutes}m")).map(Self)
    }

    /// Validate a raw whole-day count in `1..=MAX_WINDOW_DAYS`, returning the same localized error as text input.
    pub fn from_days(days: u32) -> Result<Self, String> {
        if (1..=MAX_WINDOW_DAYS).contains(&days) {
            return Ok(Self(days * MINUTES_PER_DAY));
        }
        culprit_model::window::parse_window_redacted(&format!("{days}d")).map(Self)
    }

    /// Parse a human window string (`6h`, `90m`, `2d`, `1d12h`), rejecting `0` and `> 90d`.
    pub fn parse(text: &str) -> Result<Self, String> {
        culprit_model::window::parse_window_redacted(text).map(Self)
    }

    /// The bounded window in minutes (`1..=129_600`).
    pub const fn minutes(self) -> u32 {
        self.0
    }
}

/// Failure when resolving mutually exclusive `window` text and `window_days`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowResolutionError {
    Conflict,
    Invalid(String),
}

/// Resolve an optional duration string (`window`) or whole-day count (`window_days`), rejecting `0` and `> 90d`.
pub fn resolve_window(
    window: Option<&str>,
    window_days: Option<u32>,
) -> Result<Option<WindowMinutes>, WindowResolutionError> {
    match (window, window_days) {
        (Some(_), Some(_)) => Err(WindowResolutionError::Conflict),
        (Some(text), None) => WindowMinutes::parse(text).map(Some).map_err(WindowResolutionError::Invalid),
        (None, Some(days)) => WindowMinutes::from_days(days).map(Some).map_err(WindowResolutionError::Invalid),
        (None, None) => Ok(None),
    }
}

/// Resolve an already-parsed `--window` value alongside an optional `--window-days` value, rejecting `0` and `> 90d`.
pub fn resolve_parsed(
    window: Option<WindowMinutes>,
    window_days: Option<u32>,
) -> Result<Option<WindowMinutes>, String> {
    match window {
        Some(minutes) => Ok(Some(minutes)),
        None => window_days.map(WindowMinutes::from_days).transpose(),
    }
}

/// Validate an optional raw minute window passed to Workspace reporting helpers or front doors.
pub fn validate_optional_minutes(window_minutes: Option<u32>) -> culprit_core::Result<Option<u32>> {
    window_minutes
        .map(|minutes| WindowMinutes::from_minutes(minutes).map(WindowMinutes::minutes).map_err(Error::invalid))
        .transpose()
}

/// Validate a raw lookback duration in hours (`1m..=90d`), rejecting non-finite, subnormal, `< 1m`, or `> 90d`.
pub fn validate_since_hours(hours: f64) -> culprit_core::Result<f64> {
    if !hours.is_finite() || !hours.is_normal() || hours < MIN_SINCE_HOURS {
        return Err(Error::invalid(culprit_core::parse_window("0m").unwrap_err()));
    }
    if hours > MAX_SINCE_HOURS {
        return Err(Error::invalid(too_long_message(&format!("{hours}h"))));
    }
    Ok(hours)
}

/// Validate a live wait-sample duration (`MIN_WAIT_SAMPLE_SECONDS..=max_seconds`), rejecting `0` or above ceiling.
pub fn validate_wait_sample_seconds(seconds: u32, max_seconds: u32) -> culprit_core::Result<u32> {
    if (MIN_WAIT_SAMPLE_SECONDS..=max_seconds).contains(&seconds) {
        return Ok(seconds);
    }
    if seconds < MIN_WAIT_SAMPLE_SECONDS {
        return Err(Error::invalid(culprit_core::parse_window("0m").unwrap_err()));
    }
    Err(Error::invalid(format!("wait sample duration {seconds}s exceeds the {max_seconds}s maximum")))
}

/// Format the localized over-ceiling error message for a rejected duration string.
pub fn too_long_message(given: &str) -> String {
    match culprit_core::parse_window("91d") {
        Err(message) => message.replace("\"91d\"", &format!("\"{given}\"")),
        Ok(_) => unreachable!("91d always exceeds MAX_WINDOW_MINUTES"),
    }
}

/// Failure when parsing a bounded lookback duration (`--since`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SinceParseError {
    Unreadable(String),
    UnknownUnit(String),
    NotPositive,
    TooLong(String),
}

/// Parse a lookback duration (`90m`, `24h`, `7d`, `hour`/`hours`, `min`/`minutes`, `day`/`days`, or bare hours)
/// into a positive finite number of hours capped at [`MAX_SINCE_HOURS`] (90 days).
pub fn parse_since_hours(text: &str) -> Result<f64, SinceParseError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(SinceParseError::Unreadable(trimmed.to_owned()));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let split = lowered.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(lowered.len());
    let (number, unit) = lowered.split_at(split);
    // Reject non-numeric prefixes like "NaN" or "inf" (where split == 0 so number is empty).
    if number.trim().is_empty() {
        return Err(SinceParseError::Unreadable(trimmed.to_owned()));
    }
    let value: f64 = number.trim().parse().map_err(|_| SinceParseError::Unreadable(trimmed.to_owned()))?;
    if value.is_nan() || value <= 0.0 {
        return Err(SinceParseError::NotPositive);
    }
    let hours = match unit {
        "" | "h" | "hour" | "hours" => value,
        "m" | "min" | "minutes" => value / 60.0,
        "d" | "day" | "days" => value * 24.0,
        _ => return Err(SinceParseError::UnknownUnit(unit.to_owned())),
    };
    if !hours.is_finite() || hours > MAX_SINCE_HOURS {
        return Err(SinceParseError::TooLong(trimmed.to_owned()));
    }
    if !hours.is_normal() || hours < MIN_SINCE_HOURS {
        return Err(SinceParseError::NotPositive);
    }
    Ok(hours)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_minutes_enforces_one_minute_to_ninety_days_table() {
        for (days, expected) in [(1, MINUTES_PER_DAY), (90, MAX_WINDOW_MINUTES)] {
            assert_eq!(WindowMinutes::from_days(days).unwrap().minutes(), expected, "days={days}");
            assert_eq!(resolve_window(None, Some(days)).unwrap().unwrap().minutes(), expected, "resolve days={days}");
        }
        for rejected in [0, 91, u32::MAX] {
            assert!(WindowMinutes::from_days(rejected).is_err(), "days={rejected}");
            assert!(resolve_window(None, Some(rejected)).is_err(), "resolve days={rejected}");
        }
        for minutes in [1, MAX_WINDOW_MINUTES] {
            assert_eq!(WindowMinutes::from_minutes(minutes).unwrap().minutes(), minutes);
            assert_eq!(validate_optional_minutes(Some(minutes)).unwrap(), Some(minutes));
        }
        for rejected in [0, MAX_WINDOW_MINUTES + 1, u32::MAX] {
            assert!(WindowMinutes::from_minutes(rejected).is_err(), "minutes={rejected}");
            assert!(validate_optional_minutes(Some(rejected)).is_err(), "validate minutes={rejected}");
        }
        assert_eq!(resolve_window(Some("90d"), None).unwrap().unwrap().minutes(), MAX_WINDOW_MINUTES);
        assert_eq!(resolve_window(Some("1m"), None).unwrap().unwrap().minutes(), 1);
        for rejected in ["0m", "0h", "0d", "90d1m", "91d", "999999d", "1e100d", "-1h", "NaN"] {
            assert!(resolve_window(Some(rejected), None).is_err(), "text={rejected}");
        }
        assert_eq!(resolve_window(Some("6h"), Some(2)), Err(WindowResolutionError::Conflict));
        assert_eq!(resolve_window(None, None), Ok(None));

        let temp = tempfile::tempdir().unwrap();
        let ws = crate::Workspace::open_in(temp.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        ws.connections()
            .add(crate::NewConnection {
                name: "shop".into(),
                input: "postgresql://localhost/shop".into(),
                engine: Some(culprit_core::engine_ids::POSTGRES),
                auth: Some(culprit_core::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        for bad in [0, MAX_WINDOW_MINUTES + 1, u32::MAX] {
            let err = ws.reports().latest("shop", crate::ReportOptions::window(Some(bad))).unwrap_err();
            assert_eq!(err.code, culprit_core::ErrorCode::InvalidInput, "latest_report window={bad}");
        }
    }

    #[test]
    fn since_parser_enforces_positive_finite_ninety_day_ceiling_table() {
        assert_eq!(parse_since_hours("1m"), Ok(MIN_SINCE_HOURS));
        assert_eq!(parse_since_hours("90m"), Ok(1.5));
        assert_eq!(parse_since_hours("24h"), Ok(24.0));
        assert_eq!(parse_since_hours("7d"), Ok(168.0));
        assert_eq!(parse_since_hours("90d"), Ok(MAX_SINCE_HOURS));
        assert_eq!(parse_since_hours("6"), Ok(6.0));
        assert_eq!(parse_since_hours("12 hours"), Ok(12.0));
        let subnormal_hours = format!("0.{}1h", "0".repeat(315));
        let subnormal_minutes = format!("0.{}1m", "0".repeat(308));
        for rejected in [
            "",
            "0m",
            "0h",
            "0.5m",
            "0.001h",
            "1e-320h",
            "1e-308m",
            subnormal_hours.as_str(),
            subnormal_minutes.as_str(),
            "-1h",
            "-5",
            "NaN",
            "inf",
            "91d",
            "999999d",
            "1e100d",
            "2161h",
            "soon",
        ] {
            assert!(parse_since_hours(rejected).is_err(), "since={rejected}");
        }
    }

    #[test]
    fn workspace_latest_report_enforces_the_same_one_minute_to_ninety_day_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
        let ws = crate::Workspace::open_in(dir.path(), roster);
        ws.connections()
            .add(crate::NewConnection {
                name: "shop".into(),
                input: "postgres://reader@fixture.invalid/shop".into(),
                auth: Some(culprit_core::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let fixture: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
        for (id, minutes) in [("20261001T010000", 1), ("20261001T020000", MAX_WINDOW_MINUTES)] {
            let mut report = fixture.clone();
            report.snapshot.id = id.into();
            report.snapshot.connection = "shop".into();
            report.snapshot.options =
                Some(culprit_core::SnapshotOptions::default().with_window_minutes(minutes).unwrap());
            crate::reports::save_for_connection(&ws, "shop", &report).unwrap();
        }
        assert_eq!(
            ws.reports().latest("shop", crate::ReportOptions::window(Some(0))).unwrap_err().code,
            culprit_core::ErrorCode::InvalidInput
        );
        assert_eq!(
            ws.reports().latest("shop", crate::ReportOptions::window(Some(1))).unwrap().unwrap().snapshot.id,
            "20261001T010000"
        );
        assert_eq!(
            ws.reports()
                .latest("shop", crate::ReportOptions::window(Some(MAX_WINDOW_MINUTES)))
                .unwrap()
                .unwrap()
                .snapshot
                .id,
            "20261001T020000"
        );
        assert_eq!(
            ws.reports().latest("shop", crate::ReportOptions::window(Some(u32::MAX))).unwrap_err().code,
            culprit_core::ErrorCode::InvalidInput
        );
    }

    #[tokio::test]
    async fn wait_sample_rejects_out_of_range_seconds_without_clamping() {
        let dir = tempfile::tempdir().unwrap();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
        let ws = crate::Workspace::open_in(dir.path(), roster);
        ws.connections()
            .add(crate::NewConnection {
                name: "shop".into(),
                input: "postgres://reader@fixture.invalid/shop".into(),
                auth: Some(culprit_core::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        for bad in [0, 61, u32::MAX] {
            let err = ws.execution().wait_sample("shop", bad).await.unwrap_err();
            assert_eq!(err.code, culprit_core::ErrorCode::InvalidInput, "wait_sample seconds={bad}: {err:?}");
        }
    }

    #[tokio::test]
    async fn deadlocks_rejects_out_of_range_and_non_finite_since_hours() {
        let dir = tempfile::tempdir().unwrap();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
        let ws = crate::Workspace::open_in(dir.path(), roster);
        ws.connections()
            .add(crate::NewConnection {
                name: "shop".into(),
                input: "postgres://reader@fixture.invalid/shop".into(),
                auth: Some(culprit_core::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        for bad in [0.0, 0.001, -1.0, f64::MIN_POSITIVE, 1e-320, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 2160.1] {
            let err = ws.execution().deadlocks("shop", bad).await.unwrap_err();
            assert_eq!(err.code, culprit_core::ErrorCode::InvalidInput, "deadlocks since_hours={bad}: {err:?}");
        }
    }
}
