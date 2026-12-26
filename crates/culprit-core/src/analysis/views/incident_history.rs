//! Bind the concrete native signal and source-read answers to the shared history view.
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, DiagnosticOriginalCondition,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticSignal, SourceReadStageState, shared_answer,
};
use culprit_check_kit::{
    own_signals::{OwnSignal, SignalName},
    replication::OwnGauge,
};
use culprit_checks::{
    views::incident_history::{Guidance, NativeLinks, ReportedEpisode, shortened_list},
    work_share::incident,
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    ActivityCondition, DiagnosticLifecycle,
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::{NativeIncident, Recurrence},
};
mod mssql;

impl ReportedEpisode for DiagnosticEpisode {
    fn unlisted(&self) -> Vec<Message> {
        self.signal.native_incident().map(NativeIncident::unlisted).unwrap_or_default()
    }

    fn native_links(&self) -> NativeLinks<'_> {
        let reused = self
            .source_reads
            .iter()
            .filter_map(|stage| {
                let reuse = self.source_read_context_reuse(&stage.focus)?;
                let (label, _) = reuse.question.history_reuse()?;
                Some((label, reuse.reference))
            })
            .collect();
        NativeLinks {
            baselines: (self.signal.counter_interval().map(|interval| interval.evidence().before).into_iter())
                .chain(self.report.as_ref().and_then(DiagnosticReport::compared_with))
                .chain(self.recovery.as_ref().and_then(DiagnosticRecoveryProof::compared_with))
                .collect(),
            replication: self
                .signal
                .replication_pressure()
                .map(|point| (&point.baseline.reference, &point.increase.reference)),
            reused,
            followups: self.source_read_captures().collect(),
        }
    }

    fn missing_right(intent: &DiagnosticInvestigationIntent) -> Option<Message> {
        match &intent.focus {
            DiagnosticFocus::SourceRead { .. } => None,
            question => question.missing_right(),
        }
    }

    fn finding(intent: &DiagnosticInvestigationIntent, found: Option<u32>) -> Option<Message> {
        intent.focus.finding(found)
    }

    fn native_guidance(&self) -> Guidance {
        let verdict =
            self.report.as_ref().and_then(DiagnosticReport::original_verdict).and_then(|v| v.detail(&self.signal));
        let condition = verdict.as_ref().map(|v| v.explanation.clone()).unwrap_or_else(|| question_label(&self.signal));
        let next_step = if let DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Provider { incident },
            ..
        } = &self.signal
        {
            let native = incident.native();
            Some(if self.lifecycle == DiagnosticLifecycle::Resolved {
                native.verification()
            } else {
                verdict.and_then(|v| v.investigation).unwrap_or_else(|| native.guidance())
            })
        } else if let Some(opened) = self.signal.heavy_statement() {
            if self.lifecycle == DiagnosticLifecycle::Resolved {
                Some(incident::verification())
            } else {
                self.answered_next_step().or_else(|| incident::next_step(opened))
            }
        } else {
            self.answered_next_step()
        };
        let mut guidance =
            Guidance { condition, next_step, signal_reasons: self.signal.recorded_details(), read_reasons: Vec::new() };
        if self.issue.as_ref().is_some_and(DiagnosticAnalysisIssue::lacks_permission) {
            guidance.signal_reasons.extend(self.signal.of_its_engine().and_then(OwnSignal::missing_right));
        }
        if let Some(DiagnosticReport::OriginalObservation { peers, left_out: more @ 1.., .. }) = &self.report {
            guidance.signal_reasons.push(shortened_list(1 + peers.len(), *more));
        }
        guidance.signal_reasons.extend(self.moments.iter().flat_map(culprit_checks::moments::happened));
        guidance.signal_reasons.extend(incident::whole_hour(&self.whole_hour));
        if let Some(Recurrence::Statement(returned)) = &self.recurrence {
            guidance.signal_reasons.extend(incident::came_back(returned));
        }
        guidance.signal_reasons.extend(self.normal_by_now());
        guidance.signal_reasons.extend(self.goes_on_in.as_ref().map(culprit_checks::blocking::goes_on_in));
        guidance.signal_reasons.extend(self.earlier.as_ref().map(culprit_checks::following::goes_on_from));
        match &self.recovery {
            Some(DiagnosticRecoveryProof::QuietHours { since, until, .. }) => {
                let over = self.signal.heavy_statement().map(|opened| incident::over(opened, since, until));
                guidance.signal_reasons.extend(over);
            }
            Some(DiagnosticRecoveryProof::HistoryReplaced { at, .. }) => {
                guidance.signal_reasons.push(incident::replaced(at));
            }
            Some(DiagnosticRecoveryProof::ServerRestarted { at, .. }) => {
                guidance.signal_reasons.push(culprit_checks::views::incident_history::ended_by_restart(at));
            }
            Some(DiagnosticRecoveryProof::AnotherCopyTookOver { observed_at, .. }) => {
                guidance.signal_reasons.push(culprit_checks::views::incident_history::ended_by_takeover(observed_at));
            }
            _ => {}
        }
        if let Some(trigger) = self.signal.replication_pressure() {
            guidance.signal_reasons.push(message!("incident.trend.sustained"));
            if let Some(DiagnosticRecoveryProof::ReplicationGaugeReturned { observed_at, point, .. }) = &self.recovery {
                guidance.signal_reasons.push(message!(
                    "incident.trend.recovered",
                    at = MessageValue::Timestamp(observed_at.to_string()),
                    value = trigger.gauge.typed_value(point.value.get())
                ));
            }
        }

        for stage in self.source_reads.iter() {
            if let Some(reuse) = self.source_read_context_reuse(&stage.focus)
                && let Some((_, details)) = reuse.question.history_reuse()
            {
                guidance.read_reasons.extend(details);
                continue;
            }
            let mut details: Vec<_> = stage.focus.question.recorded_prompt().into_iter().collect();
            details.extend(stage.focus.prerequisite.history());
            if let SourceReadStageState::Answered { answer } = &stage.state {
                details.extend(shared_answer(stage));
                details.extend(answer.history());
            }
            if stage.state.lacks_permission() {
                details.extend(stage.focus.question.missing_right());
            }
            guidance.record_stage(&stage.state, details);
        }
        guidance
    }
}

impl DiagnosticEpisode {
    /// What the answer of one of its questions says to do.
    fn answered_next_step(&self) -> Option<Message> {
        self.source_reads.iter().find_map(|stage| match &stage.state {
            SourceReadStageState::Answered { answer } => answer.history_next_step(),
            _ => None,
        })
    }
}

// Names the controller's existing typed question, without reinterpreting a native wait or attributing a cause.
fn question_label(signal: &DiagnosticSignal) -> Message {
    let kind = match signal {
        DiagnosticSignal::OriginalObservation { condition, .. } => return condition.investigation_label(),
        DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. } => "long-running",
        DiagnosticSignal::Activity { condition: ActivityCondition::Blocked, .. } => "blocked",
        DiagnosticSignal::Activity { condition: ActivityCondition::IdleBlocker, .. } => "idle-blocker",
        DiagnosticSignal::LockWait { .. } => "lock",
        // The poll says nothing about memory, and only one of the engines measures it afterwards.
        DiagnosticSignal::ClientResultOutput { .. } => "client-output",
        DiagnosticSignal::Engine(signal) => match signal.name() {
            SignalName::Own(name) => return name,
            SignalName::Kind(kind) => kind,
        },
    };
    message!("view.incident_history.condition", kind = MessageValue::keyword(kind))
}
#[cfg(test)]
pub(crate) mod tests;
