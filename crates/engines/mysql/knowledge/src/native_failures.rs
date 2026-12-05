//! Interpret the error buffer's recorded conditions without inferring the affected statement.

pub mod error_log;

/// Both native MySQL/MariaDB log families belong to the same diagnostic history owner.
pub fn owns_failure_history(owner: &culprit_model::EngineId) -> bool {
    *owner == crate::ID
}

use culprit_model::t;

pub fn explanation(code: Option<&str>, subsystem: Option<&str>, priority: &str) -> Option<(String, String, String)> {
    Some(match code {
        Some("MY-011809") if subsystem == Some("Server") && priority == "Warning" => (
            t!("incident.mysql.purged_gtids.source_title"),
            t!("incident.mysql.purged_gtids.source"),
            t!("incident.mysql.purged_gtids.investigate"),
        ),
        Some("MY-010935") => (
            t!("view.native_failures.cause.allocation.title"),
            t!("view.native_failures.cause.allocation.explanation"),
            t!("view.native_failures.cause.allocation.investigation"),
        ),
        Some("MY-010934") => (
            t!("view.native_failures.cause.resources.title"),
            t!("view.native_failures.cause.resources.explanation"),
            t!("view.native_failures.cause.resources.investigation"),
        ),
        Some("MY-013131") => (
            t!("view.native_failures.cause.sort.title"),
            t!("view.native_failures.cause.sort.explanation"),
            t!("view.native_failures.cause.sort.investigation"),
        ),
        _ => return None,
    })
}
