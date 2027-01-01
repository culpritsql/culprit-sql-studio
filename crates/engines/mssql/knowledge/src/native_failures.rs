//! What a retained event establishes about a request.

pub mod reads;
use culprit_check_kit::sections::failures::{FailureView, entry};
use culprit_model::{i18n::ReportText, message};
pub mod extended_events;

use culprit_model::i18n::{Message, MessageValue};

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
        MssqlExtendedEventKind::ErrorReported { number: number @ (701 | 802 | 8645), severity, .. } => {
            // All three say that memory ran out, and each of them misses something else.
            let missing = || {
                MessageValue::keyword(match number {
                    701 => "request",
                    802 => "page",
                    _ => "grant",
                })
            };
            let title = message!(
                "native_logs.mssql.memory_error.title",
                number = MessageValue::Digits(number.to_string()),
                severity = MessageValue::Count(severity as f64),
                missing = missing()
            );
            (
                title.into(),
                message!("native_logs.mssql.memory_error.explanation", missing = missing()).into(),
                message!("native_logs.mssql.memory_error.investigation", missing = missing()).into(),
            )
        }
        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => (
            ReportText::from(message!(
                "native_logs.mssql.error.title",
                number = MessageValue::Digits(number.to_string()),
                severity = MessageValue::Count(severity as f64)
            )),
            ReportText::from(message!("native_logs.mssql.error.explanation")),
            ReportText::from(message!("native_logs.mssql.error.investigation")),
        ),
        MssqlExtendedEventKind::DeadlockReport { graphs } => (
            ReportText::from(deadlock_title(graphs)),
            ReportText::from(message!("native_logs.mssql.deadlock.explanation")),
            ReportText::from(message!("native_logs.mssql.deadlock.investigation")),
        ),
    }
}

/// SQL Server writes one report for all deadlocks that it finds at once.
fn deadlock_title(deadlocks: u32) -> Message {
    if deadlocks > 1 {
        message!("native_logs.mssql.deadlock.several.title", n = MessageValue::Count(deadlocks.into()))
    } else {
        message!("native_logs.mssql.deadlock.title")
    }
}

pub(crate) fn view(
    batch: &extended_events::MssqlExtendedEventsSnapshot,
) -> FailureView<'_, extended_events::MssqlExtendedEventObservation> {
    FailureView {
        batch,
        limitations: |rows| limitations(!rows.is_empty(), rows.iter().any(|row| row.timestamp_utc.is_none())),
        explain: |row| {
            let mut event = entry(row.position, explanation(&row.kind));
            event.title_message = Some(event.title.message());
            event
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{MssqlExtendedEventKind, explanation};

    fn words(number: u32) -> [String; 3] {
        let kind = MssqlExtendedEventKind::ErrorReported {
            number,
            severity: 17,
            state: 1,
            intercepted: None,
            user_defined: None,
        };
        let (title, explanation, investigation) = explanation(&kind);
        [title.to_string(), explanation.to_string(), investigation.to_string()]
    }

    #[test]
    fn each_memory_error_says_what_was_missing() {
        for (number, title, missing, next) in [
            (701, "SQL Server error 701, severity 17: no memory for a request", "resource pool", "memory limit"),
            (802, "SQL Server error 802, severity 17: no free page in the buffer pool", "buffer pool", "memory limit"),
            (8645, "SQL Server error 8645, severity 17: a query got no memory in time", "waited", "statistics"),
        ] {
            let [said, explanation, investigation] = words(number);
            assert_eq!(said, title);
            assert!(explanation.contains(missing), "{explanation}");
            assert!(explanation.contains("doesn't say which query held the memory"), "{explanation}");
            assert!(investigation.contains(next), "{investigation}");
        }
        for number in [700, 702, 801, 803, 8644, 8646] {
            let [title, explanation, _] = words(number);
            assert_eq!(title, format!("SQL Server error {number}, severity 17"));
            assert!(!explanation.contains("memory"), "{explanation}");
        }
    }
}
