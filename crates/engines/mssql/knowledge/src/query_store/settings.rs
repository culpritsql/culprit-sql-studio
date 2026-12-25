//! Query Store settings produce configuration cases independently of Agent collection and report wording.

use super::{QueryStoreReadMode, RecordedMode, WaitCapture};
use culprit_model::{
    catalog::Setting,
    i18n::{CatalogKey, Message, MessageValue},
    message,
};

pub const ACTUAL_STATE: &str = "query_store_options.actual_state_desc";
pub const READ_ONLY_REASON: &str = "query_store_options.readonly_reason";
pub const SIZE_MB: &str = "query_store_options.current_storage_size_mb";
pub const MAX_SIZE_MB: &str = "query_store_options.max_storage_size_mb";
pub const CLEANUP_MODE: &str = "query_store_options.size_based_cleanup_mode_desc";
pub const CAPTURE_MODE: &str = "query_store_options.query_capture_mode_desc";
pub const WAIT_MODE: &str = "query_store_options.wait_stats_capture_mode_desc";

pub const SETTINGS: &[&str] =
    &[ACTUAL_STATE, READ_ONLY_REASON, SIZE_MB, MAX_SIZE_MB, CLEANUP_MODE, CAPTURE_MODE, WAIT_MODE];

const BUSY_STATEMENTS: f64 = 5000.0;
const STORAGE_HIGH_WATERMARK: f64 = 0.9;

const DATABASE_READ_ONLY: u64 = 1;
const SINGLE_USER: u64 = 2;
const EMERGENCY: u64 = 4;
const SECONDARY: u64 = 8;
/// It's read-only because its own setting says so.
const SET: u64 = 0;
const SIZE_LIMIT: u64 = 65_536;
const STATEMENT_LIMIT: u64 = 131_072;
const FLUSH_MEMORY: u64 = 262_144;
const DISK_FULL: u64 = 524_288;
const BY_DESIGN: u64 = DATABASE_READ_ONLY | SINGLE_USER | EMERGENCY | SECONDARY;

pub const REASONS: &[(u64, CatalogKey<'static>)] = &[
    (DATABASE_READ_ONLY, culprit_model::catalog_key!("check.config.query_store_read_only.reason.database_read_only")),
    (SINGLE_USER, culprit_model::catalog_key!("check.config.query_store_read_only.reason.single_user")),
    (EMERGENCY, culprit_model::catalog_key!("check.config.query_store_read_only.reason.emergency")),
    (SECONDARY, culprit_model::catalog_key!("check.config.query_store_read_only.reason.secondary")),
    (SIZE_LIMIT, culprit_model::catalog_key!("check.config.query_store_read_only.reason.size_limit")),
    (STATEMENT_LIMIT, culprit_model::catalog_key!("check.config.query_store_read_only.reason.statements")),
    (FLUSH_MEMORY, culprit_model::catalog_key!("check.config.query_store_read_only.reason.flush_memory")),
    (DISK_FULL, culprit_model::catalog_key!("check.config.query_store_read_only.reason.disk_full")),
];

pub struct QueryStoreInput<'a> {
    pub actual_state: Option<&'a str>,
    pub read_only_reason: Option<u64>,
    pub used_mb: Option<f64>,
    pub max_mb: Option<f64>,
    pub cleanup_mode: Option<&'a str>,
    pub capture_mode: Option<&'a str>,
    pub wait_mode: Option<&'a str>,
    pub window_statements: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOnlyFix {
    Room,
    Capture,
    Disk,
    Wait,
    Resume,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum QueryStoreCase {
    Off,
    ReadOnly { reason: u64, fix: ReadOnlyFix, max_mb: Option<f64> },
    Size { used_mb: f64, max_mb: f64 },
    CaptureAll { busy: bool, statements: Option<f64> },
    WaitsOff,
}

/// The statistics tile can describe the measured capacity even when the operation mode is unknown.
/// Changing the setting requires the additional read-write evidence in the configuration check.
pub fn storage_warning(settings: &[Setting]) -> Option<Message> {
    let value = |name| Setting::named(settings, name).map(|row| row.value.as_str());
    let (used, max) =
        high_storage_usage(value(SIZE_MB)?.parse().ok(), value(MAX_SIZE_MB)?.parse().ok(), value(CLEANUP_MODE))?;
    Some(message!("view.dashboard.statistics.query_store_full", share = MessageValue::Percent(used / max)))
}

fn high_storage_usage(used_mb: Option<f64>, max_mb: Option<f64>, cleanup_mode: Option<&str>) -> Option<(f64, f64)> {
    let (used, max) = (used_mb?, max_mb?);
    (max > 0.0
        && used / max >= STORAGE_HIGH_WATERMARK
        && cleanup_mode.is_none_or(|mode| !mode.eq_ignore_ascii_case("AUTO")))
    .then_some((used, max))
}

/// Retain case order and leave verdict, wording and SQL construction to the existing check.
pub fn evaluate(input: QueryStoreInput<'_>) -> Vec<QueryStoreCase> {
    let mut cases = Vec::new();
    let Some(state) = input.actual_state.and_then(RecordedMode::from_setting) else {
        return cases;
    };
    let RecordedMode::Readable(mode) = state else {
        return vec![QueryStoreCase::Off];
    };
    if mode == QueryStoreReadMode::ReadOnly
        && let Some(reason) = input.read_only_reason.filter(|reason| *reason & BY_DESIGN == 0)
    {
        cases.push(QueryStoreCase::ReadOnly { reason, fix: read_only_fix(reason), max_mb: input.max_mb });
    }
    if mode == QueryStoreReadMode::ReadWrite
        && let Some((used_mb, max_mb)) = high_storage_usage(input.used_mb, input.max_mb, input.cleanup_mode)
    {
        cases.push(QueryStoreCase::Size { used_mb, max_mb });
    }
    if input.capture_mode.is_some_and(|mode| mode.eq_ignore_ascii_case("ALL")) {
        cases.push(QueryStoreCase::CaptureAll {
            busy: input.window_statements.is_some_and(|count| count >= BUSY_STATEMENTS),
            statements: input.window_statements.filter(|count| *count > 0.0),
        });
    }
    if input.wait_mode.and_then(WaitCapture::from_setting) == Some(WaitCapture::Disabled) {
        cases.push(QueryStoreCase::WaitsOff);
    }
    cases
}

/// Query Store records nothing while it's read-only. A readable secondary is always read-only, and shows the history that
/// its primary goes on recording.
pub(crate) fn has_stopped(mode: QueryStoreReadMode, read_only_reason: Option<u64>) -> bool {
    mode == QueryStoreReadMode::ReadOnly && read_only_reason != Some(SECONDARY)
}

fn read_only_fix(reason: u64) -> ReadOnlyFix {
    if reason == SET {
        ReadOnlyFix::Resume
    } else if reason & SIZE_LIMIT != 0 {
        ReadOnlyFix::Room
    } else if reason & STATEMENT_LIMIT != 0 {
        ReadOnlyFix::Capture
    } else if reason & DISK_FULL != 0 {
        ReadOnlyFix::Disk
    } else {
        ReadOnlyFix::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(state: &str) -> QueryStoreInput<'_> {
        QueryStoreInput {
            actual_state: Some(state),
            read_only_reason: Some(SIZE_LIMIT | DISK_FULL),
            used_mb: Some(90.0),
            max_mb: Some(100.0),
            cleanup_mode: None,
            capture_mode: Some("ALL"),
            wait_mode: Some("OFF"),
            window_statements: Some(5000.0),
        }
    }

    #[test]
    fn read_only_reason_priority_and_intentional_non_recording_are_preserved() {
        let cases = evaluate(input("read_only"));
        assert_eq!(
            cases[0],
            QueryStoreCase::ReadOnly { reason: SIZE_LIMIT | DISK_FULL, fix: ReadOnlyFix::Room, max_mb: Some(100.0) }
        );
        let intentional = QueryStoreInput { read_only_reason: Some(SIZE_LIMIT | SECONDARY), ..input("READ_ONLY") };
        assert!(!evaluate(intentional).iter().any(|case| matches!(case, QueryStoreCase::ReadOnly { .. })));
        assert_eq!(evaluate(input("OFF")), vec![QueryStoreCase::Off]);
        let read_only = |reason| evaluate(QueryStoreInput { read_only_reason: reason, ..input("READ_ONLY") });
        assert_eq!(
            read_only(Some(SET))[0],
            QueryStoreCase::ReadOnly { reason: SET, fix: ReadOnlyFix::Resume, max_mb: Some(100.0) }
        );
        for silent in [None, Some(SECONDARY), Some(DATABASE_READ_ONLY)] {
            assert!(
                !read_only(silent).iter().any(|case| matches!(case, QueryStoreCase::ReadOnly { .. })),
                "{silent:?}"
            );
        }
    }

    #[test]
    fn a_readable_secondary_shows_a_history_that_goes_on() {
        let stopped = |reason| has_stopped(QueryStoreReadMode::ReadOnly, reason);
        assert!(!stopped(Some(SECONDARY)));
        for reason in [None, Some(0), Some(SIZE_LIMIT), Some(SIZE_LIMIT | SECONDARY), Some(DATABASE_READ_ONLY)] {
            assert!(stopped(reason), "{reason:?}");
        }
        for mode in [QueryStoreReadMode::ReadWrite, QueryStoreReadMode::ReadCaptureSecondary] {
            assert!(!has_stopped(mode, Some(SIZE_LIMIT)), "the reason is from before");
        }
    }

    #[test]
    fn unknown_modes_do_not_authorize_operation_or_capture_changes_by_substring() {
        for state in ["OFFLINE", "TRANSITION_TO_OFF", "NOT_READ_ONLY", "FUTURE_READ_WRITE"] {
            assert!(evaluate(input(state)).is_empty(), "{state}");
        }
        let unknown_wait = QueryStoreInput { wait_mode: Some("UNKNOWN_OFF"), capture_mode: None, ..input("read_only") };
        assert!(!evaluate(unknown_wait).contains(&QueryStoreCase::WaitsOff));
    }

    #[test]
    fn capacity_warning_uses_the_measured_ratio_and_respects_automatic_cleanup() {
        let setting = |name: &str, value: &str| Setting {
            name: name.into(),
            value: value.into(),
            default_value: None,
            scope: "database".into(),
        };
        let maximum = setting(MAX_SIZE_MB, "1000");
        let used = setting(SIZE_MB, "900");
        assert_eq!(
            storage_warning(&[used.clone(), maximum.clone()]),
            Some(message!("view.dashboard.statistics.query_store_full", share = MessageValue::Percent(0.9)))
        );
        assert!(storage_warning(&[setting(SIZE_MB, "899"), maximum.clone()]).is_none());
        assert!(storage_warning(&[used.clone(), setting(MAX_SIZE_MB, "0")]).is_none());
        assert!(storage_warning(&[setting(SIZE_MB, "unknown"), maximum.clone()]).is_none());
        assert!(storage_warning(std::slice::from_ref(&used)).is_none());
        assert!(storage_warning(&[used, maximum, setting(CLEANUP_MODE, "aUtO")]).is_none());
    }

    #[test]
    fn size_and_statement_thresholds_preserve_absence_and_secondary_policy() {
        assert_eq!(
            evaluate(input("READ_WRITE")),
            vec![
                QueryStoreCase::Size { used_mb: 90.0, max_mb: 100.0 },
                QueryStoreCase::CaptureAll { busy: true, statements: Some(5000.0) },
                QueryStoreCase::WaitsOff,
            ]
        );
        let secondary = QueryStoreInput { window_statements: None, ..input("READ_CAPTURE_SECONDARY") };
        assert_eq!(
            evaluate(secondary),
            vec![QueryStoreCase::CaptureAll { busy: false, statements: None }, QueryStoreCase::WaitsOff,]
        );
        let auto = QueryStoreInput { cleanup_mode: Some("AUTO"), ..input("READ_WRITE") };
        assert!(!evaluate(auto).iter().any(|case| matches!(case, QueryStoreCase::Size { .. })));
    }
}
