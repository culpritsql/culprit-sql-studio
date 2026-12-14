//! A continuation may supply shared counters. Only the original point can identify
//! transaction candidates, and neither a cache overflow nor xmin proves a causal statement.
use super::{
    PostgresSlruChange, PostgresTransactionMetadata, SlruEndpoint, TransactionActor, TransactionMetadataAnswer,
    invalid, report,
};
use crate::backend_activity::CapturedBackend;
use culprit_model::{
    ActivityKey, Result, SourceState,
    i18n::MessageValue,
    identity::BlockingRequestState,
    locate_error, message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityLock, RequestPoint},
    derived_diagnosis::{
        CachedStatementEvidence, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity,
        explanation::IncidentExplanation,
    },
    reports::incident_history_report::IncidentHistoryEvidence,
};

pub enum CounterFollowup<'a> {
    Unplanned,
    Pending,
    Recorded(&'a TransactionMetadataAnswer),
}

impl CounterFollowup<'_> {
    /// A named follow-up never borrows a different point from ambient history.
    fn selects(&self, first: &TransactionMetadataAnswer, reference: &DiagnosticEvidenceRef) -> bool {
        match self {
            Self::Unplanned => true,
            Self::Pending => false,
            Self::Recorded(answer) => answer
                .observation
                .as_ref()
                .is_some_and(|second| first.observation.as_ref() == Some(reference) || second == reference),
        }
    }

    fn describe<Q>(
        &self,
        incident: &mut IncidentExplanation<Q>,
        initial_time: Option<&str>,
        endpoints: &[SlruEndpoint<'_>],
    ) -> Result<()> {
        let Self::Recorded(later) = self else { return Ok(()) };
        if !later.is_valid() {
            return Err(locate_error!(invalid()));
        }
        incident.add_limitation(message!(
            "view.transaction_metadata.continuation.recorded",
            from = MessageValue::Timestamp(later.result_context.observed_from.clone()),
            until = MessageValue::Timestamp(later.result_context.observed_until.clone()),
            state = MessageValue::keyword(match later.source_state {
                SourceState::Collected => "collected",
                SourceState::Partial => "partial",
                SourceState::Empty => "empty",
                SourceState::Unavailable => "unavailable",
                SourceState::NotApplicable => "not-applicable",
            })
        ));
        incident.add_limitation(message!(
            "view.transaction_metadata.continuation.request",
            end = MessageValue::keyword(match later.request_end {
                Some(BlockingRequestState::SameStatement) => "same",
                Some(BlockingRequestState::Changed) => "changed",
                Some(BlockingRequestState::Missing) => "missing",
                _ => "other",
            })
        ));
        if let Some(point) = SlruEndpoint::for_answer(later, endpoints)? {
            record(incident, point.reference());
        } else {
            incident.add_limitation(message!("view.transaction_metadata.continuation.unavailable"));
        }
        if let Some(at) = initial_time {
            incident.add_limitation(message!(
                "view.transaction_metadata.continuation.original",
                at = MessageValue::Timestamp(at.into())
            ));
        }
        Ok(())
    }
}

impl TransactionMetadataAnswer {
    /// The original cache participant may supply a statement. An observed xmin
    /// holder can only supply a session and client, never its current SQL.
    pub fn retained_explanation<N: CapturedBackend + Clone, L: ActivityLock, Cached: CachedStatementEvidence>(
        &self,
        point: Option<&PostgresTransactionMetadata<RequestPoint<N, L>>>,
        continuation: CounterFollowup<'_>,
        mut endpoints: Vec<SlruEndpoint<'_>>,
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<N, Cached>>> {
        endpoints.retain(|endpoint| continuation.selects(self, endpoint.reference()));
        let report = report::explain(self, point, &endpoints)?;
        let mut incident = IncidentExplanation::from_messages(
            report.summary.into_message(),
            report.investigation.into_message(),
            report.verify.into_message(),
        );
        if let (Some(_), Some(reference)) = (point, &self.observation) {
            record(&mut incident, reference);
        }
        continuation.describe(&mut incident, point.map(|original| original.observed_at.as_str()), &endpoints)?;
        for change in &report.slru_changes {
            if let PostgresSlruChange::Observed { before, after, .. } = change {
                record(&mut incident, before);
                record(&mut incident, after);
            }
        }
        for message in report.limitation_messages {
            incident.add_limitation(message);
        }
        let Some(point) = point else { return Ok(incident) };
        let reference = self.observation.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        for cache in &point.caches {
            let actor = cache.actor.transaction_witness().ok_or_else(|| locate_error!(invalid()))?;
            if cache.overflowed == Some(true)
                && actor.key.request.is_some()
                && report.observed_overflows.contains(&actor.key.session)
            {
                incident.candidates.push(DerivedIncidentQuery::from_qualified_request(&cache.actor, reference.clone()));
            }
        }
        for observed in &report.observed_xmin_sources {
            let Some(holder) = point.xmin_retaining_session(observed) else { continue };
            let session = holder.session.as_ref().ok_or_else(|| locate_error!(invalid()))?;
            let client = holder
                .client
                .as_ref()
                .filter(|client| client.application.is_some() || client.user.is_some() || client.host.is_some());
            incident.candidates.push(DerivedIncidentQuery {
                causal_role: None,
                identity: Some(DerivedQueryIdentity::Activity {
                    actor: ActivityKey { session: session.clone(), request: None, transaction: None },
                    statement: None,
                }),
                sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                caller: client.map(|client| DerivedCaller {
                    client: Some(client.clone()),
                    session_context: None,
                    evidence: reference.clone(),
                }),
                evidence: vec![reference.clone()],
            });
        }
        if incident.candidates.iter().any(|candidate| !candidate.is_valid()) {
            return Err(locate_error!(invalid()));
        }
        Ok(incident)
    }
}

fn record<Q>(incident: &mut IncidentExplanation<Q>, reference: &DiagnosticEvidenceRef) {
    if !incident.context_evidence.iter().any(|row| row.reference.as_ref() == Some(reference)) {
        incident.context_evidence.push(IncidentHistoryEvidence {
            label: message!("view.transaction_metadata.slru.evidence").into(),
            capture: reference.capture_ref(),
            reference: Some(reference.clone()),
            availability: message!("view.transaction_metadata.slru.authenticated").into(),
        });
    }
}
