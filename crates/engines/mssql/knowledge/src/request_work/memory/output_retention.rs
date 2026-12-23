//! Pure wording and limitation rules for client-output-wait memory-grant retention.
use culprit_model::i18n::ReportText;
use culprit_model::{Counter, i18n::MessageValue, message};

use culprit_model::reports::memory_participants::{MemoryParticipantMechanism, MemoryParticipantsReport};
use culprit_mssql_portable::reports::memory::{OutputGrantRetentionReport, OutputGrantRetentionStatus};

/// Only the selected reservation can establish retention. A peer may qualify independently.
pub(crate) fn render(
    memory: MemoryParticipantsReport,
    subject_key: Option<String>,
    read_complete: bool,
    original_wait_ms: Option<Counter>,
    observed_output_wait_ms: Option<Counter>,
) -> OutputGrantRetentionReport {
    let entry = subject_key.as_ref().and_then(|key| memory.entries.iter().find(|entry| &entry.observation_key == key));
    let observed_output_wait_ms = entry.and(observed_output_wait_ms);
    let (status, summary, investigation, verify) = match entry {
        Some(entry) if entry.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait) => (
            OutputGrantRetentionStatus::Observed,
            entry.explanation.clone(),
            entry.investigation.clone(),
            entry.verify.clone(),
        ),
        other => (
            if other.is_some() {
                OutputGrantRetentionStatus::NotEstablished
            } else {
                OutputGrantRetentionStatus::ContextUnavailable
            },
            ReportText::from(message!("view.output_grant_retention.not_established")),
            ReportText::from(message!("view.output_grant_retention.action")),
            ReportText::from(message!("view.output_grant_retention.verify")),
        ),
    };
    let mut limitations = memory.limitations.clone();
    limitations.extend([
        ReportText::from(message!("view.output_grant_retention.limit.cause")),
        ReportText::from(message!("view.output_grant_retention.limit.points")),
        ReportText::from(message!("view.output_grant_retention.limit.locks")),
    ]);
    if !read_complete {
        limitations.push(ReportText::from(message!("view.output_grant_retention.limit.read")));
    }
    if status != OutputGrantRetentionStatus::Observed {
        limitations.push(ReportText::from(message!("view.output_grant_retention.limit.absence")));
    }
    if let Some(value) = original_wait_ms {
        limitations.push(ReportText::from(message!(
            "view.output_grant_retention.original_wait",
            value = MessageValue::Digits(value.into())
        )));
    }
    if let Some(value) = observed_output_wait_ms {
        limitations.push(ReportText::from(message!(
            "view.output_grant_retention.observed_wait",
            value = MessageValue::Digits(value.into())
        )));
    }
    if original_wait_ms.is_none() || observed_output_wait_ms.is_none() {
        limitations.push(ReportText::from(message!("view.output_grant_retention.limit.duration")));
    }
    OutputGrantRetentionReport { status, subject_key, memory, summary, investigation, verify, limitations }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        ActivityKey, NativeActivityIdentity, NativeIdentity,
        reports::memory_participants::MemoryParticipantExplanation, t,
    };

    fn reservation_report() -> MemoryParticipantsReport {
        let title = crate::request_work::memory::report::REPORT_TITLE.display();
        let entry = |key: &str| MemoryParticipantExplanation {
            observation_key: key.to_owned(),
            observation_identity: NativeIdentity::new(key),
            mechanism: None,
            qualified_request: None,
            title: title.clone(),
            explanation: title.clone(),
            investigation: title.clone(),
            verify: title.clone(),
            grant_admission: None,
        };
        let peer = MemoryParticipantExplanation {
            mechanism: Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait),
            qualified_request: Some(ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T07:00:00.1533333".into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T07:01:00Z".into() }),
                transaction: None,
            }),
            explanation: message!("view.request_memory.output_wait.explanation").into(),
            investigation: message!("view.request_memory.output_wait.investigation").into(),
            verify: message!("view.request_memory.output_wait.verify").into(),
            ..entry("peer")
        };
        MemoryParticipantsReport {
            source_state: Some(culprit_model::SourceState::Partial),
            source_reason: None,
            summary: String::new(),
            limitations: vec![],
            entries: vec![peer, entry("subject")],
            admission_resources: vec![],
            title,
        }
    }

    #[test]
    fn only_the_selected_reservation_can_supply_the_wait_explanation() {
        let report = reservation_report();
        let expected = report.entries[0].clone();
        let absent = render(report.clone(), None, false, Some(Counter::new(150)), None);
        assert_eq!(absent.status, OutputGrantRetentionStatus::ContextUnavailable);
        assert_eq!(absent.summary, t!("view.output_grant_retention.not_established"));
        let selected = render(report, Some("peer".into()), true, Some(Counter::new(150)), Some(Counter::new(200)));
        assert_eq!(selected.status, OutputGrantRetentionStatus::Observed);
        assert_eq!(selected.summary, expected.explanation);
        assert_eq!(selected.investigation, expected.investigation);
        assert_eq!(selected.verify, expected.verify);
        assert!(!selected.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.absence")));
        assert!(!selected.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.duration")));
    }

    #[test]
    fn an_unopened_subject_cannot_publish_the_saved_followup_wait_duration() {
        let expected = render(reservation_report(), None, false, Some(Counter::new(150)), None);
        let reopened =
            render(reservation_report(), None, false, Some(Counter::new(150)), Some(Counter::new(9007199254740993)));
        assert_eq!(reopened.limitations, expected.limitations);
        assert!(
            reopened
                .limitations
                .iter()
                .any(|text| text == &t!("view.output_grant_retention.original_wait", value = "150"))
        );
        assert!(reopened.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.duration")));
    }

    #[test]
    fn includes_absence_and_missing_duration_limitations_when_not_observed() {
        let out = render(reservation_report(), Some("subject".into()), false, Some(Counter::new(150)), None);
        assert_eq!(out.status, OutputGrantRetentionStatus::NotEstablished);
        assert_eq!(out.summary, t!("view.output_grant_retention.not_established"));
        assert!(out.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.read")));
        assert!(out.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.absence")));
        assert!(out.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.duration")));
    }
}
