//! What a retained event establishes about a request.

#[cfg(feature = "plan-codecs")]
pub mod reads;
use culprit_model::{i18n::ReportText, message};
pub mod extended_events;

use culprit_model::i18n::MessageValue;

use culprit_mssql_portable::plan::MssqlExtendedEventKind;

pub fn limitations(has_rows: bool, missing_qualified_time: bool) -> Vec<ReportText> {
    let mut limitations = Vec::new();
    if has_rows {
        limitations.push(ReportText::from(message!("native_logs.mssql.limit.scope")));
        limitations.push(ReportText::from(message!("native_logs.mssql.limit.coverage")));
    }
    if missing_qualified_time {
        limitations.push(ReportText::from(message!("native_logs.mssql.unplaced")));
    }
    limitations
}

pub fn explanation(kind: &MssqlExtendedEventKind) -> (ReportText, ReportText, ReportText) {
    match *kind {
        MssqlExtendedEventKind::Attention { .. } => (
            ReportText::from(message!("native_logs.mssql.attention.title")),
            ReportText::from(message!("native_logs.mssql.attention.explanation")),
            ReportText::from(message!("native_logs.mssql.attention.investigation")),
        ),
        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => (
            ReportText::from(message!(
                "native_logs.mssql.error.title",
                number = MessageValue::Digits(number.to_string()),
                severity = MessageValue::Count(severity as f64)
            )),
            ReportText::from(message!("native_logs.mssql.error.explanation")),
            ReportText::from(message!("native_logs.mssql.error.investigation")),
        ),
        MssqlExtendedEventKind::DeadlockReport { .. } => (
            ReportText::from(message!("native_logs.mssql.deadlock.title")),
            ReportText::from(message!("native_logs.mssql.deadlock.explanation")),
            ReportText::from(message!("native_logs.mssql.deadlock.investigation")),
        ),
    }
}
pub fn owns_failure_history(engine: &culprit_model::EngineId) -> bool {
    *engine == crate::ID
}
