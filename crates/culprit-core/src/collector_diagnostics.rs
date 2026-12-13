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
    pub fn analyze(self, policy: &ActivityPolicy, analyzed_at: &str) -> Result<DiagnosticUpdate> {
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
                let mut checkpoint =
                    self.checkpoint.cloned().ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
                checkpoint.input = self.parent.clone();
                (Vec::new(), checkpoint)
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
