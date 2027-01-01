//! Render admitted native blocking evidence without granting new activity or lock authority.
mod incident;
pub mod output_retention;

use crate::blocking::{came_to_every_end, doubt_heads};
use culprit_model::{
    Result,
    i18n::{MessageValue, ReportText},
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    message, t,
};
use culprit_protocol::{
    ActivityWaitOwner, BlockingObservation, DiagnosticEvidenceRef, TransactionWaitOwner,
    activity::{ActivityBlockingFocusResult, ActivityFrameEntry, BlockingClosureStatus},
    blocking::Blocking,
    maintenance::MaintenanceReport,
    reports::{
        blocking::{BlockingReport, MaintenanceBlockingReport},
        maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport},
    },
};

/// Native membership belongs to this snapshot even if only part of its historical body is available.
pub struct FocusedClosure<'a, 'source, Row, Source> {
    pub frame: &'a culprit_protocol::activity::ActivityFrameEvidence<'source, Row, Source>,
    pub result: &'a ActivityBlockingFocusResult<Row>,
}

impl<Row: ActivityFrameEntry, Source> FocusedClosure<'_, '_, Row, Source> {
    pub fn report<Lock, Progress, Queue, Output>(
        self,
        relationships: Vec<BlockingObservation>,
        mut blocking: Option<Box<Blocking<Lock>>>,
        maintenance: MaintenanceReport,
        maintenance_progress: Option<Box<Progress>>,
        metadata_queue: Queue,
        output_retention: Output,
    ) -> Result<BlockingReport<Lock, Progress, Queue, Output>> {
        let snapshot = self.frame.native();
        let result = self.result;
        let limitations = self.limitations(&relationships, maintenance_progress.is_some());
        let observed = self.frame.index().by_key().len();
        let source_state = self.frame.outcome()?.state;
        if let Some(graph) = &mut blocking
            && !came_to_every_end(&result.closure, self.frame.read_complete())
        {
            doubt_heads(graph);
        }
        Ok(BlockingReport {
            source: self.frame.source_name().to_owned(),
            context: self.frame.context().clone(),
            source_state,
            source_reason: snapshot.coverage.stopped.map(|stop| stop.error().message_source().into()),
            read_complete: self.frame.read_complete(),
            native_rows: snapshot.native_rows,
            observed_rows: observed as u32,
            maintenance_progress,
            metadata_queue,
            output_retention,
            original: result.focus.parent.clone(),
            binding: result.binding,
            membership: result.membership,
            request_end: result.request_end,
            closure: result.closure.clone(),
            summary: summary(result, observed, snapshot.observations, relationships.len()),
            relationships,
            blocking,
            maintenance: (maintenance.maintenance_observations > 0).then(|| Box::new(maintenance)),
            title: message!("view.blocking.title").into(),
            limitations,
            investigation: ReportText::from(incident::unproven_action()),
            verify: ReportText::from(message!("view.blocking.verify")),
        })
    }

    fn limitations(&self, relationships: &[BlockingObservation], has_progress: bool) -> Vec<ReportText> {
        let snapshot = self.frame.native();
        let result = self.result;
        let mut limitations = vec![
            ReportText::from(message!("view.blocking.limit.point")),
            ReportText::from(incident::session_sql()),
            ReportText::from(message!("view.blocking.limit.population")),
        ];
        if result.binding == FocusedRequestBinding::UnverifiedOriginalScope {
            limitations.push(ReportText::from(message!("view.blocking.limit.original_scope")));
        }
        if !self.frame.context().has_qualified_local_owner() {
            limitations.push(ReportText::from(message!("view.blocking.limit.current_scope")));
        }
        if !self.frame.read_complete() {
            limitations.push(ReportText::from(message!("view.blocking.limit.read")));
        }
        if snapshot.coverage.error_code == Some(culprit_model::error::ErrorCode::PermissionDenied) {
            limitations.push(ReportText::from(message!("view.blocking.limit.visibility")));
        }
        if result.closure.is_limited() {
            limitations.push(ReportText::from(message!(
                "view.blocking.limit.bounds",
                lookups = MessageValue::Digits(result.closure.max_lookups.to_string()),
                depth = MessageValue::Digits(result.closure.max_depth.to_string()),
                participants = MessageValue::Digits(result.closure.max_participants.to_string())
            )));
        }
        if let Some(missing) = result.closure.missing {
            let count = MessageValue::Count(f64::from(missing));
            limitations.push(ReportText::from(message!("view.blocking.limit.missing", count = count)));
        }
        if relationships.iter().any(|edge| !edge.owner_observed) {
            limitations.push(ReportText::from(message!("view.blocking.limit.owner_context")));
        }
        if relationships.iter().any(BlockingObservation::reports_waiter_session_id) {
            limitations.push(ReportText::from(message!("view.blocking.limit.self_session")));
        }
        if relationships.iter().any(|edge| {
            matches!(
                &edge.owner,
                ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, native_id } if native_id == "0"
            )
        }) {
            limitations.push(ReportText::from(message!("view.blocking.limit.prepared")));
        }
        if matches!(result.request_end, BlockingRequestState::Changed | BlockingRequestState::Missing) {
            limitations.push(ReportText::from(message!("view.blocking.limit.request_end")));
        }
        if has_progress {
            limitations.push(ReportText::from(message!("view.maintenance_progress.limit.point")));
            limitations.push(ReportText::from(incident::progress_cause()));
        }

        limitations
    }
}

fn summary<Row>(result: &ActivityBlockingFocusResult<Row>, observed: usize, native: u32, edges: usize) -> ReportText {
    match result.binding {
        FocusedRequestBinding::ParticipantMissing => ReportText::from(message!("view.blocking.summary.missing")),
        FocusedRequestBinding::ParticipantChanged => ReportText::from(message!("view.blocking.summary.changed")),
        _ if observed != native as usize => ReportText::from(message!("view.blocking.summary.read_gap")),
        _ => match result.membership {
            FocusedRequestMembership::Unavailable => ReportText::from(message!("view.blocking.summary.unavailable")),
            FocusedRequestMembership::NotObserved => ReportText::from(message!("view.blocking.summary.not_observed")),
            FocusedRequestMembership::Observed if result.closure.status == BlockingClosureStatus::NotRead => {
                ReportText::from(message!("view.blocking.summary.not_read"))
            }
            FocusedRequestMembership::Observed if edges == 0 => {
                ReportText::from(message!("view.blocking.summary.no_relationships"))
            }
            FocusedRequestMembership::Observed => ReportText::from(message!(
                "view.blocking.summary.observed",
                n = edges,
                count = MessageValue::Digits(edges.to_string())
            )),
        },
    }
}

/// A later lock observation cannot fill a gap in earlier progress or establish the earlier owner.
pub fn paired_report<Lock, Command, Wait, Queue, Output>(
    original: DiagnosticEvidenceRef,
    maintenance_observation: Option<DiagnosticEvidenceRef>,
    maintenance: MaintenanceProgressReport<Command, Wait>,
    blocking: BlockingReport<Lock, MaintenanceProgressEntry<Command, Wait>, Queue, Output>,
) -> MaintenanceBlockingReport<Lock, Command, Wait, Queue, Output> {
    let mut limitations = vec![
        t!("view.maintenance_blocking.limit.separate"),
        t!("view.maintenance_blocking.limit.owner"),
        t!("view.maintenance_blocking.limit.outcome"),
    ];
    if maintenance.binding == FocusedRequestBinding::UnverifiedOriginalScope
        || blocking.binding == FocusedRequestBinding::UnverifiedOriginalScope
    {
        limitations.push(t!("view.blocking.limit.original_scope"));
    }
    MaintenanceBlockingReport {
        original,
        maintenance_observation,
        maintenance: Box::new(maintenance),
        blocking: Box::new(blocking),
        title: t!("view.maintenance_blocking.title"),
        summary: t!("view.maintenance_blocking.summary"),
        limitations,
    }
}

#[cfg(test)]
mod tests;
