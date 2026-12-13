//! Native diagnostic interpretation for authenticated Collector input.

use crate::telemetry::*;
use culprit_model::{
    Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, capture_digest, collector_fleet::ActivityPolicy};
use std::collections::BTreeMap;

pub type DiagnosticUpdate =
    culprit_protocol::collector_diagnostics::DiagnosticUpdate<DiagnosticEpisode, DiagnosticInvestigationEvent>;

pub struct DiagnosticAnalysisInput<'a> {
    /// Authenticated by the storage owner for observations tied to an earlier activity frame.
    pub original_activity: Option<&'a ActivityFrameEvidence<'a>>,
    pub source: &'a CollectionDescription,
    pub parent: &'a DiagnosticCaptureRef,
    pub controller_version: u32,
    pub investigation: Option<&'a DiagnosticInvestigationIntent>,
    pub rows: &'a [DiagnosticOriginalRow<'a>],
    pub checkpoint: Option<&'a DiagnosticCheckpoint>,
    pub original_history: Option<&'a BTreeMap<String, Option<DiagnosticEvidenceRef>>>,
    pub historical_episodes: &'a [DiagnosticEpisode],
    pub counter_predecessors: &'a [CounterIncidentFrame],
    pub replication_predecessors: &'a [ReplicationPressureFrame],
}

impl DiagnosticAnalysisInput<'_> {
    fn analyze_tasks(&self, activity: &DiagnosticCaptureRef, analyzed_at: &str) -> Result<DiagnosticUpdate> {
        let original = self.original_activity.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        if self.rows.len() > MAX_DIAGNOSTIC_INPUTS {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let rows = self
            .rows
            .iter()
            .map(|row| {
                let observation = row
                    .record
                    .operational()
                    .and_then(|row| row.body.page_wait())
                    .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
                Ok(DiagnosticFocusRow { reference: row.reference, observation })
            })
            .collect::<Result<Vec<_>>>()?;
        let update = observe_diagnostic_page_tasks(
            self.source,
            self.parent,
            &rows,
            original,
            self.checkpoint,
            analyzed_at,
            self.investigation,
        )?;
        let step_id = capture_digest(&(
            "paired-page-task-intake-v1",
            self.controller_version,
            self.parent,
            activity,
            self.checkpoint,
        ))?;
        Ok(DiagnosticUpdate {
            historical_episodes: vec![],
            step_id,
            analyzed_at: analyzed_at.into(),
            revisions: update.revisions,
            checkpoint: update.checkpoint,
        })
    }

    pub fn analyze(self, policy: &ActivityPolicy, analyzed_at: &str) -> Result<DiagnosticUpdate> {
        if self.controller_version != DIAGNOSTIC_CONTROLLER_VERSION {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if let Some(culprit_protocol::collector_diagnostics::RetainedRoute::AnalyzeTasks(activity)) =
            self.source.retained_diagnostic_route()
        {
            return self.analyze_tasks(activity, analyzed_at);
        }
        let intent = self.investigation;
        let (revisions, checkpoint) = match &self.source.observation {
            SourceObservation::Activity { header: None, scope: None, .. } => {
                let rows = self
                    .rows
                    .iter()
                    .map(|row| match row.record {
                        TelemetryRecord::Activity(observation) => {
                            Ok(DiagnosticActivityRow { reference: row.reference, observation })
                        }
                        _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
                    })
                    .collect::<Result<Vec<_>>>()?;
                let update =
                    observe_diagnostic_activity(self.source, self.parent, &rows, self.checkpoint, policy, analyzed_at)?;
                (update.revisions, update.checkpoint)
            }
            _ if let Some(analysis) = self.source.focused_analysis() => {
                let update = analysis.interpret(
                    &FocusedAnalysisInput {
                        original_activity: self.original_activity,
                        source: self.source,
                        capture: self.parent,
                        rows: self.rows,
                        analyzed_at,
                        intent,
                    },
                    self.checkpoint,
                )?;
                (update.revisions, update.checkpoint)
            }
            _ if intent.is_some_and(|intent| matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. })) => {
                let previous = self.checkpoint.ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
                DiagnosticCheckpoint::check_observation(Some(previous), &self.source.target, self.parent, analyzed_at)?;
                let updated = DiagnosticFocusUpdate::publish(
                    &previous.target,
                    self.parent,
                    previous.episodes.clone(),
                    Vec::new(),
                )?;
                (updated.revisions, updated.checkpoint)
            }
            _ if diagnostic_original_source_kind(self.source).is_some() => {
                let update = DiagnosticOriginalEvidence::new(self.source, self.parent, self.rows)?
                    .with_replication_history(self.checkpoint, self.replication_predecessors)?
                    .with_counter_predecessors(self.counter_predecessors)?
                    .observe(self.checkpoint, self.historical_episodes, analyzed_at)?;
                (update.revisions, update.checkpoint)
            }
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        let step_id = capture_digest(&(
            "diagnostic-analysis-v1",
            self.controller_version,
            self.parent,
            self.checkpoint,
            self.original_history,
            self.historical_episodes,
            matches!(self.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
                .then_some(policy),
        ))?;
        Ok(DiagnosticUpdate {
            step_id,
            analyzed_at: analyzed_at.into(),
            revisions,
            historical_episodes: self.historical_episodes.to_vec(),
            checkpoint,
        })
    }
}
