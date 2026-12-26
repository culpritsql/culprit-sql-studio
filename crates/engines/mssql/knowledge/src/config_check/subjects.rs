//! Stable configuration subjects and the native fields supporting each verdict.
use crate::catalog::settings::{QUERY_STORE_PREFIX, SettingsCatalog};
use crate::query_store::settings as capture;

pub(super) const QUERY_STORE: &str = "query-store";
pub(super) const QUERY_STORE_SIZE: &str = "query-store-size";
pub(super) const QUERY_STORE_CAPTURE: &str = "query-store-capture";
pub(super) const QUERY_STORE_WAITS: &str = "query-store-waits";
pub(super) const READ_COMMITTED_SNAPSHOT: &str = "read-committed-snapshot";
pub(super) const AUTO_CREATE_STATISTICS: &str = "auto_create_statistics";
pub(super) const AUTO_UPDATE_STATISTICS: &str = "auto_update_statistics";
pub(super) const COMPATIBILITY_LEVEL: &str = "compatibility-level";
pub(super) const COST_THRESHOLD: &str = "cost-threshold-for-parallelism";
pub(super) const LEGACY_CARDINALITY: &str = "legacy-cardinality-estimation";
pub(crate) const MAXDOP: &str = "maxdop";

/// The findings that each group of settings decides.
pub(crate) const OF_THE_DATABASE: &[&str] =
    &[READ_COMMITTED_SNAPSHOT, AUTO_CREATE_STATISTICS, AUTO_UPDATE_STATISTICS, COMPATIBILITY_LEVEL];
/// A database that allows one processor has no parallel plans, so its own limit also decides about the threshold.
pub(crate) const OF_THE_SCOPED_CONFIGURATION: &[&str] = &[LEGACY_CARDINALITY, MAXDOP, COST_THRESHOLD];
pub(crate) const OF_THE_SERVER: &[&str] = &[COST_THRESHOLD, MAXDOP];
pub(crate) const OF_QUERY_STORE: &[&str] = &[QUERY_STORE, QUERY_STORE_SIZE, QUERY_STORE_CAPTURE, QUERY_STORE_WAITS];

/// Use the same keys that the producer passes to setting_decision. An ordinary
/// field named after a composite subject cannot substitute for its evidence.
pub fn includes_field(subject: &str, catalog: SettingsCatalog, field: &str) -> bool {
    use SettingsCatalog::{Database, QueryStore, Scoped, Server};
    let capture_options = |keys: &[&str]| {
        catalog == QueryStore && keys.iter().any(|key| key.strip_prefix(QUERY_STORE_PREFIX) == Some(field))
    };
    match subject {
        QUERY_STORE => capture_options(&[capture::ACTUAL_STATE, capture::READ_ONLY_REASON]),
        QUERY_STORE_SIZE => {
            capture_options(&[capture::ACTUAL_STATE, capture::SIZE_MB, capture::MAX_SIZE_MB, capture::CLEANUP_MODE])
        }
        QUERY_STORE_CAPTURE => capture_options(&[capture::ACTUAL_STATE, capture::CAPTURE_MODE]),
        QUERY_STORE_WAITS => capture_options(&[capture::ACTUAL_STATE, capture::WAIT_MODE]),
        READ_COMMITTED_SNAPSHOT => {
            catalog == Database && matches!(field, "is_read_committed_snapshot_on" | "snapshot_isolation_state_desc")
        }
        AUTO_CREATE_STATISTICS => catalog == Database && field == "is_auto_create_stats_on",
        AUTO_UPDATE_STATISTICS => catalog == Database && field == "is_auto_update_stats_on",
        COMPATIBILITY_LEVEL => catalog == Database && field == "compatibility_level",
        COST_THRESHOLD => catalog == Server && field == "cost threshold for parallelism",
        LEGACY_CARDINALITY => catalog == Scoped && field == "LEGACY_CARDINALITY_ESTIMATION",
        MAXDOP => matches!((catalog, field), (Server, "max degree of parallelism") | (Scoped, "MAXDOP")),
        _ => field == subject,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_supports_only_the_verdict_about_itself() {
        use SettingsCatalog::{Database, Scoped};
        for (subject, field) in [
            (AUTO_CREATE_STATISTICS, "is_auto_create_stats_on"),
            (AUTO_UPDATE_STATISTICS, "is_auto_update_stats_on"),
            (COMPATIBILITY_LEVEL, "compatibility_level"),
        ] {
            assert!(includes_field(subject, Database, field), "{subject}");
            assert!(!includes_field(subject, Scoped, field), "{subject} of another catalog");
            assert!(!includes_field(subject, Database, "is_read_only"), "{subject} from another field");
        }
    }
}
