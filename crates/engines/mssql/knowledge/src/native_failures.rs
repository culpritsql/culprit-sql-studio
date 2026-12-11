//! What a retained event establishes about a request.

pub mod extended_events;

use culprit_model::{format, i18n::MessageValue, t};

use culprit_mssql_portable::plan::MssqlExtendedEventKind;

pub fn limitations(has_rows: bool, missing_qualified_time: bool) -> Vec<String> {
    let mut limitations = Vec::new();
    if has_rows {
        limitations.push(t!("native_logs.mssql.limit.scope"));
        limitations.push(t!("native_logs.mssql.limit.coverage"));
    }
    if missing_qualified_time {
        limitations.push(t!("native_logs.mssql.unplaced"));
    }
    limitations
}

pub fn explanation(kind: &MssqlExtendedEventKind) -> (String, String, String) {
    match *kind {
        MssqlExtendedEventKind::Attention { .. } => (
            t!("native_logs.mssql.attention.title"),
            t!("native_logs.mssql.attention.explanation"),
            t!("native_logs.mssql.attention.investigation"),
        ),
        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => (
            t!("native_logs.mssql.error.title", number = number.to_string(), severity = format::count(severity as f64)),
            t!("native_logs.mssql.error.explanation"),
            t!("native_logs.mssql.error.investigation"),
        ),
        MssqlExtendedEventKind::DeadlockReport { .. } => (
            t!("native_logs.mssql.deadlock.title"),
            t!("native_logs.mssql.deadlock.explanation"),
            t!("native_logs.mssql.deadlock.investigation"),
        ),
    }
}
pub fn title_message(kind: &MssqlExtendedEventKind) -> culprit_model::i18n::Message {
    match *kind {
        MssqlExtendedEventKind::Attention { .. } => culprit_model::message!("native_logs.mssql.attention.title"),
        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => culprit_model::message!(
            "native_logs.mssql.error.title",
            number = MessageValue::Digits(number.to_string()),
            severity = MessageValue::Count(severity as f64)
        ),
        MssqlExtendedEventKind::DeadlockReport { .. } => culprit_model::message!("native_logs.mssql.deadlock.title"),
    }
}
pub fn owns_failure_history(engine: &culprit_model::EngineId) -> bool {
    *engine == crate::ID
}
