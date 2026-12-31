//! Every question starts from what was read before. A newer look at the same session, or at the same thing that it waited
//! for, never takes its place.

use super::*;
use crate::collector::diagnostics::whole_input;
use crate::collector::outbox::EvidenceRead;
use culprit_protocol::own_focus::BuildsOn;

impl EvidencePlanner<'_> {
    pub(super) async fn focus(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        question: EpisodeQuestion<'_>,
    ) -> Planned<Box<DiagnosticFocus>> {
        if let EpisodeQuestion::Followup(stage) = question {
            return self.source_read(outbox, target, episode, binding, stage).await;
        }
        let selector = question.selector();
        let plan = match episode.question_start(&selector) {
            QuestionStart::Record(reference) => {
                let (source, row) = self.original(outbox, target, reference).await?;
                // The log names no execution that this server could be asked about.
                let focus = RecordedExecutionFocus::from_record(&source, &row, reference)
                    .ok_or(Unasked::Never(DiagnosticAnalysisIssue::EvidenceUnavailable))?;
                return Ok(Box::new(DiagnosticFocus::RecordedExecution { focus: Box::new(focus) }));
            }
            QuestionStart::OneRow(reference) => {
                let (source, row) = self.original(outbox, target, reference).await?;
                let TelemetryRecord::Activity(original) = &row.record else {
                    return Err(rule_broken!(DeliveryProblem::Integrity.error()).into());
                };
                episode.plan_focus(&source, original, reference)
            }
            QuestionStart::WholePoll(reference) => {
                let poll = self.poll(outbox, target, &reference.capture_ref()).await?;
                episode.plan_from_poll(&selector, &poll.activity_frame().map_err(Rejected::Rule)?)
            }
            QuestionStart::LaterRow(reference) => {
                let (source, row) = self.original(outbox, target, reference).await?;
                let from = source.own_scope().and_then(BuildsOn::built_from);
                let from = from.ok_or_else(|| rule_broken!(DeliveryProblem::Integrity.error()))?;
                let poll = self.poll(outbox, target, &from.poll).await?;
                let frame = poll.activity_frame().map_err(Rejected::Rule)?;
                episode.plan_from_later_row(&source, &row.record, reference, &frame)
            }
        };
        ready(plan.map_err(Rejected::Rule)?)
    }

    /// The whole poll that a question starts from. It is read once for all the questions of a round.
    async fn poll(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        capture: &DiagnosticCaptureRef,
    ) -> Planned<&DiagnosticInput> {
        let key = capture.proof().map_err(Rejected::Rule)?;
        if !self.polls.contains_key(&key) {
            if self.polls.len() == MAX_QUESTIONS_PER_PASS {
                return Err(locate_error!(DeliveryProblem::Capacity.error()).into());
            }
            let connection = &target.connection;
            let read = EvidenceRead { operation: "read-activity", connection, capture: &capture.capture, row: None };
            let found = whole_input(outbox, read, capture, self.recovery, self.round).await;
            let poll = resolved(found)?;
            if poll.parent != *capture || !poll.source.is_poll() {
                return Err(rule_broken!(DeliveryProblem::Integrity.error()).into());
            }
            self.polls.insert(key.clone(), poll);
        }
        let poll = self.polls.get(&key).ok_or_else(|| rule_broken!(DeliveryProblem::Integrity.error()))?;
        Ok(poll)
    }
}

pub(super) fn ready(plan: DiagnosticFocusPlan) -> Planned<Box<DiagnosticFocus>> {
    match plan {
        DiagnosticFocusPlan::Ready(focus) => Ok(focus),
        DiagnosticFocusPlan::NotRequired => Err(Unasked::NotNow),
        DiagnosticFocusPlan::Unavailable(issue) => Err(Unasked::Never(issue)),
    }
}
