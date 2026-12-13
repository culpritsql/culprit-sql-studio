//! Interpret the error buffer's recorded conditions without inferring the affected statement.

use culprit_check_kit::sections::failures::{FailureSource, NativeFailureBuffer, entry};
use culprit_model::sections::RetainedFailureExplanation;
use culprit_model::{i18n::ReportText, message};
pub mod error_log;

/// Both native MySQL/MariaDB log families belong to the same diagnostic history owner.
pub fn owns_failure_history(owner: &culprit_model::EngineId) -> bool {
    *owner == crate::ID
}

pub fn explanation(
    code: Option<&str>,
    subsystem: Option<&str>,
    priority: &str,
) -> Option<(ReportText, ReportText, ReportText)> {
    Some(match code {
        Some("MY-011809") if subsystem == Some("Server") && priority == "Warning" => (
            ReportText::from(message!("incident.mysql.purged_gtids.source_title")),
            ReportText::from(message!("incident.mysql.purged_gtids.source")),
            ReportText::from(message!("incident.mysql.purged_gtids.investigate")),
        ),
        Some("MY-010935") => (
            ReportText::from(message!("view.native_failures.cause.allocation.title")),
            ReportText::from(message!("view.native_failures.cause.allocation.explanation")),
            ReportText::from(message!("view.native_failures.cause.allocation.investigation")),
        ),
        Some("MY-010934") => (
            ReportText::from(message!("view.native_failures.cause.resources.title")),
            ReportText::from(message!("view.native_failures.cause.resources.explanation")),
            ReportText::from(message!("view.native_failures.cause.resources.investigation")),
        ),
        Some("MY-013131") => (
            ReportText::from(message!("view.native_failures.cause.sort.title")),
            ReportText::from(message!("view.native_failures.cause.sort.explanation")),
            ReportText::from(message!("view.native_failures.cause.sort.investigation")),
        ),
        _ => return None,
    })
}

impl NativeFailureBuffer for error_log::MysqlErrorLogSnapshot {
    fn source(&self) -> FailureSource<'_> {
        FailureSource::new(&self.source, &self.observations, self.resource.as_ref())
    }

    fn is_valid(&self) -> bool {
        error_log::MysqlErrorLogSnapshot::is_valid(self)
    }

    fn limitations(&self) -> Vec<ReportText> {
        Vec::new()
    }

    fn entries(&self) -> Vec<RetainedFailureExplanation> {
        self.observations
            .iter()
            .map(|row| {
                let words = explanation(row.error_code.as_deref(), row.subsystem.as_deref(), &row.priority)
                    .unwrap_or_else(culprit_check_kit::sections::unclassified_failure_texts);
                entry(row.position, words)
            })
            .collect()
    }
}
