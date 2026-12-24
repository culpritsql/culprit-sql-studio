//! A reader and a native lock edge can establish a session role. Aggregate cancellations
//! and the request's current SQL are separate observations.
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::DerivedCausalRoleKind,
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    identity::BlockingRequestState,
    message,
};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticEvidenceRef,
    activity::{ActivityRequestFocus, RequestPoint},
    derived_diagnosis::{
        CachedStatementEvidence, DerivedIncidentQuery, DerivedQueryIdentity, explanation::IncidentExplanation,
    },
    secondary_recovery::{ReadableSecondaryRecoveryReport, RecoveryReaderRole, RecoveryWindow},
};

/// A read may have a confirmed header but no readable response row.
pub fn baseline<Change>(source_state: SourceState) -> ReadableSecondaryRecoveryReport<Change> {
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

pub fn qualify<Change>(report: &mut ReadableSecondaryRecoveryReport<Change>, request_end: BlockingRequestState) {
    if request_end != BlockingRequestState::SameStatement {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.request")));
    }
    if report.readers.is_empty() {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.owner")));
    }
}

pub fn answer_reasons(retained: bool) -> Vec<Message> {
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

/// The source owner authenticated both points. Only the original request may
/// contribute candidate SQL, and only while membership was actually observed.
pub struct Reader<'a, Row> {
    pub observation: &'a DiagnosticEvidenceRef,
    pub window: RecoveryWindow<'a, ActivityRequestFocus<Row>>,
}

pub fn incident<Change, Session: Clone, Lock, Cached: CachedStatementEvidence>(
    report: ReadableSecondaryRecoveryReport<Change>,
    reader: Option<Reader<'_, RequestPoint<Session, Lock>>>,
) -> Result<IncidentExplanation<DerivedIncidentQuery<Session, Cached>>> {
    let mut explanation = IncidentExplanation::words(&report.summary, &report.investigation, &report.verify);
    explanation.add_limits(report.limitations);
    if report.readers.is_empty() && reader.is_none() {
        return Ok(explanation);
    }
    let reader = reader.ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let focus = reader.window.focus();
    for evidence in report.readers {
        let role = match evidence.role {
            RecoveryReaderRole::GrantedRelationHolder => DerivedCausalRoleKind::NativeGrantedRelationLockHolder,
            RecoveryReaderRole::NativeRedoBlocker => DerivedCausalRoleKind::NativeBlockingOwner,
        };
        explanation.culprits.push(DerivedIncidentQuery::actor(
            vec![reader.observation.clone(), focus.parent.clone()],
            DerivedQueryIdentity::NativeWaitOwner(ActivityWaitOwner::Session {
                id: evidence.session.id,
                generation: Some(evidence.session.generation),
            }),
            role,
            None,
        )?);
    }
    if reader.window.observed() {
        explanation
            .candidates
            .push(DerivedIncidentQuery::from_qualified_request(&focus.original, focus.parent.clone()));
    }
    Ok(explanation)
}

#[cfg(test)]
mod tests;
