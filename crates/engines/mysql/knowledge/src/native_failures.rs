//! Interpret the error buffer's recorded conditions without inferring the affected statement.

use culprit_check_kit::sections::{
    failures::{FailureView, entry},
    unclassified_failure_texts,
};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
pub mod error_log;
#[cfg(test)]
mod tests;
use error_log::Alarm;

fn explanation(code: Option<&str>, subsystem: Option<&str>, priority: &str) -> (ReportText, ReportText, ReportText) {
    match code {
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
        _ => named_by_its_code(code, subsystem, priority),
    }
}

/// An entry without words of its own. Its text can contain values, so all that a person gets to read are its columns.
fn named_by_its_code(
    code: Option<&str>,
    subsystem: Option<&str>,
    priority: &str,
) -> (ReportText, ReportText, ReportText) {
    let (title, mut explanation, investigation) = unclassified_failure_texts(code);
    if let Some((alarm, code)) = code.and_then(|code| Some((Alarm::of(code)?, MessageValue::name(code)))) {
        explanation = match alarm {
            Alarm::Damage => message!("view.native_failures.mysql.damage", code = code),
            Alarm::Crash => message!("view.native_failures.mysql.crash", code = code),
            Alarm::NoSpace => message!("view.native_failures.mysql.no_space", code = code),
            Alarm::NoMemory => message!("view.native_failures.mysql.no_memory", code = code),
        }
        .into();
    }
    if let Some(subsystem) = subsystem {
        let written_by = message!(
            "view.native_failures.mysql.written_by",
            subsystem = subsystem.to_owned(),
            priority = priority.to_owned()
        );
        explanation = Message::append_paragraph(explanation.into_message(), written_by).into();
    }
    (title, explanation, investigation)
}

pub(crate) fn view(batch: &error_log::MysqlErrorLogSnapshot) -> FailureView<'_, error_log::MysqlErrorLogObservation> {
    FailureView {
        batch,
        limitations: |_| Vec::new(),
        explain: |row| {
            entry(row.position, explanation(row.error_code.as_deref(), row.subsystem.as_deref(), &row.priority))
        },
    }
}
