//! Bind the concrete native signal and source-read answers to the shared history view.
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticRecoveryProof, DiagnosticReport, DiagnosticSignal,
    MssqlDiagnosticSignal, PostgresDiagnosticSignal, SourceReadStageState,
};
use culprit_checks::views::incident_history::{Guidance, NativeLinks, ReportedEpisode};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{ActivityCondition, DiagnosticLifecycle};
mod mssql;

impl ReportedEpisode for DiagnosticEpisode {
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
            counter_baseline: self.signal.counter_interval().map(|interval| interval.evidence().before),
            replication: self
                .signal
                .replication_pressure()
                .map(|point| (&point.baseline.reference, &point.increase.reference)),
            reused,
            followups: self.source_read_captures().collect(),
        }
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
        } else {
            self.source_reads.iter().find_map(|stage| match &stage.state {
                SourceReadStageState::Answered { answer } => answer.history_next_step(),
                _ => None,
            })
        };
        let mut guidance =
            Guidance { condition, next_step, signal_reasons: self.signal.recorded_details(), read_reasons: Vec::new() };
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
            stage.focus.question.append_history_prerequisite(&stage.focus.prerequisite, &mut details);
            if let SourceReadStageState::Answered { answer } = &stage.state {
                answer.append_history(&mut details);
            }
            guidance.record_stage(&stage.state, details);
        }
        guidance
    }
}

// Names the controller's existing typed question, without reinterpreting a native wait or attributing a cause.
fn question_label(signal: &DiagnosticSignal) -> Message {
    let kind = match signal {
        DiagnosticSignal::OriginalObservation { condition, .. } => return condition.investigation_label(),
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::WorkerStarvation { .. }) => {
            return message!("view.worker_starvation.question");
        }
        DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. } => "long-running",
        DiagnosticSignal::Activity { condition: ActivityCondition::Blocked, .. } => "blocked",
        DiagnosticSignal::Activity { condition: ActivityCondition::IdleBlocker, .. } => "idle-blocker",
        DiagnosticSignal::LockWait { .. } => "lock",
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }) => "memory",
        DiagnosticSignal::ClientResultOutput { .. } => return message!("view.output_grant_retention.title"),
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }) => "compilation",
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance { .. }) => "log",
        DiagnosticSignal::Postgres(PostgresDiagnosticSignal::TransactionMetadataWait { .. }) => {
            return message!("view.transaction_metadata.title");
        }
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }) => "page",
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }) => "task-page",
    };
    message!("view.incident_history.condition", kind = MessageValue::keyword(kind))
}
#[cfg(test)]
pub(crate) mod tests;
