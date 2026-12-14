//! Native diagnostic interpretation for authenticated Collector input.

use crate::telemetry::*;
use culprit_model::{
    Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};
use culprit_protocol::collector_diagnostics::RetainedRoute;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, capture_digest, collector_fleet::ActivityPolicy};
use std::collections::BTreeMap;

pub type DiagnosticUpdate =
    culprit_protocol::collector_diagnostics::DiagnosticUpdate<DiagnosticEpisode, DiagnosticInvestigationIntent>;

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
    fn step_id(&self, policy: &ActivityPolicy, retained: Option<RetainedRoute<'_>>) -> Result<String> {
        if let Some(RetainedRoute::PairedActivity(activity)) = retained {
            return capture_digest(&(
                "paired-page-task-intake-v1",
                self.controller_version,
                self.parent,
                activity,
                self.checkpoint,
            ));
        }
        capture_digest(&(
            "diagnostic-analysis-v1",
            self.controller_version,
            self.parent,
            self.checkpoint,
            self.original_history,
            self.historical_episodes,
            matches!(self.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
                .then_some(policy),
        ))
    }

    pub fn analyze(self, policy: &ActivityPolicy, analyzed_at: &str) -> Result<DiagnosticUpdate> {
        if self.controller_version != DIAGNOSTIC_CONTROLLER_VERSION {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let focused = self.source.focused_analysis();
        let retained = focused.as_ref().and_then(FocusedAnalysis::retained_route);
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
            _ if let Some(analysis) = focused => {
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
        let step_id = self.step_id(policy, retained)?;
        Ok(DiagnosticUpdate {
            step_id,
            analyzed_at: culprit_model::UtcInstant::parse(analyzed_at)
                .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
            revisions,
            historical_episodes: self.historical_episodes.to_vec(),
            checkpoint,
        })
    }
}
