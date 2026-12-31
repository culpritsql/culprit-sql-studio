//! A reader and a native lock edge can establish a session role. Aggregate cancellations
//! and the request's current SQL are separate observations.
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    identity::BlockingRequestState,
    message,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityRequestFocus, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipant},
    secondary_recovery::{ReadableSecondaryRecoveryReport, RecoveryWindow},
};

/// A read may have a confirmed header but no readable response row.
pub fn baseline<Change>(source_state: SourceState) -> ReadableSecondaryRecoveryReport<Change> {
    if source_state == SourceState::NotApplicable {
        return in_no_group();
    }
    let mut report = ReadableSecondaryRecoveryReport {
        source_state,
        summary: ReportText::from(message!("view.secondary_recovery.unavailable")),
        investigation: ReportText::from(message!("view.secondary_recovery.action_unknown")),
        verify: ReportText::from(message!("view.secondary_recovery.verify")),
        readers: vec![],
        conflict_changes: vec![],
        limitations: vec![
            ReportText::from(message!("view.secondary_recovery.limit.cause")),
            ReportText::from(message!("view.secondary_recovery.limit.sql")),
            ReportText::from(message!("view.secondary_recovery.limit.endpoints")),
        ],
    };
    if source_state == SourceState::Partial {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.partial")));
    }
    report
}

/// Its server says that the database takes no writes and is in no group. That's a whole answer, so nothing limits it. Nobody
/// asked whether it's a standby that gets restores, so that stays open.
fn in_no_group<Change>() -> ReadableSecondaryRecoveryReport<Change> {
    ReadableSecondaryRecoveryReport {
        source_state: SourceState::NotApplicable,
        summary: ReportText::from(message!("view.secondary_recovery.in_no_group")),
        investigation: ReportText::from(message!("view.secondary_recovery.in_no_group_action")),
        verify: ReportText::from(message!("view.secondary_recovery.in_no_group_verify")),
        readers: vec![],
        conflict_changes: vec![],
        limitations: vec![],
    }
}

pub fn qualify<Change>(report: &mut ReadableSecondaryRecoveryReport<Change>, request_end: BlockingRequestState) {
    if request_end != BlockingRequestState::SameStatement {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.request")));
    }
    if report.readers.is_empty() {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.owner")));
    }
}

pub fn answer_reasons(source_state: SourceState, retained: bool) -> Vec<Message> {
    if source_state == SourceState::NotApplicable {
        return vec![
            message!("view.secondary_recovery.question"),
            message!("view.secondary_recovery.in_no_group"),
            message!("view.secondary_recovery.in_no_group_action"),
        ];
    }
    vec![
        message!("view.secondary_recovery.question"),
        if retained {
            message!("view.secondary_recovery.retained")
        } else {
            message!("view.secondary_recovery.unavailable")
        },
        message!("view.secondary_recovery.limit.cause"),
    ]
}

/// The source owner authenticated both points. The reader is the original request, and its SQL is only what it ran then.
pub struct Reader<'a, Row> {
    pub observation: &'a DiagnosticEvidenceRef,
    pub window: RecoveryWindow<'a, ActivityRequestFocus<Row>>,
}

pub fn incident<Change, Session: NativeSessionDetails + Clone, Lock>(
    report: ReadableSecondaryRecoveryReport<Change>,
    reader: Option<Reader<'_, RequestPoint<Session, Lock>>>,
) -> Result<IncidentExplanation> {
    let mut explanation =
        IncidentExplanation::words(DerivedClaimKind::Observed, &report.summary, &report.investigation, &report.verify);
    explanation.add_limits(report.limitations);
    let holds = !report.readers.is_empty();
    let Some(reader) = reader else {
        return if holds { Err(DeliveryProblem::Integrity.error()) } else { Ok(explanation) };
    };
    if report.readers.iter().any(|evidence| evidence.session != *reader.window.session()) {
        return Err(DeliveryProblem::Integrity.error());
    }
    if holds || reader.window.observed() {
        let focus = reader.window.focus();
        let role = if holds { Role::Holder } else { Role::Context };
        let at = &focus.original_observed_at;
        let mut participant =
            DerivedParticipant::from_activity(&focus.original, [role], at, None, focus.parent.clone());
        participant.evidence.push(reader.observation.clone());
        explanation.participants.add(participant)?;
    }
    Ok(explanation)
}

#[cfg(test)]
mod tests;
