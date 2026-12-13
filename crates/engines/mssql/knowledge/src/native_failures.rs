//! What a retained event establishes about a request.

#[cfg(feature = "plan-codecs")]
pub mod reads;
use culprit_check_kit::sections::failures::{FailureSource, NativeFailureBuffer, entry};
use culprit_model::sections::RetainedFailureExplanation;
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

impl NativeFailureBuffer for extended_events::MssqlExtendedEventsSnapshot {
    fn source(&self) -> FailureSource<'_> {
        FailureSource::new(&self.source, &self.observations, self.resource.as_ref())
    }

    fn is_valid(&self) -> bool {
        extended_events::MssqlExtendedEventsSnapshot::is_valid(self)
    }

    fn limitations(&self) -> Vec<ReportText> {
        limitations(!self.observations.is_empty(), self.observations.iter().any(|row| row.timestamp_utc.is_none()))
    }

    fn entries(&self) -> Vec<RetainedFailureExplanation> {
        self.observations
            .iter()
            .map(|row| {
                let mut event = entry(row.position, explanation(&row.kind));
                event.title_message = Some(event.title.message());
                event
            })
            .collect()
    }
}
