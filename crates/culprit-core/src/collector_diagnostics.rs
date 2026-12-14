//! Native diagnostic interpretation for authenticated Collector input.

use crate::telemetry::diagnostic_custody::{DiagnosticRoute, diagnostic_route};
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
    pub investigation: Option<&'a DiagnosticInvestigationLineage>,
    pub rows: &'a [DiagnosticOriginalRow<'a>],
    pub checkpoint: Option<&'a DiagnosticCheckpoint>,
    pub original_history: Option<&'a BTreeMap<String, Option<DiagnosticEvidenceRef>>>,
    pub historical_episodes: &'a [DiagnosticEpisode],
    pub counter_predecessors: &'a [CounterIncidentFrame],
    pub replication_predecessors: &'a [ReplicationPressureFrame],
}

impl DiagnosticAnalysisInput<'_> {
    fn step_id(&self, policy: &ActivityPolicy, route: &DiagnosticRoute<'_>) -> Result<String> {
        if let DiagnosticRoute::Focused(analysis, _) = route
            && let Some(RetainedRoute::PairedActivity(activity)) = analysis.retained_route()
        {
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
            matches!(route, DiagnosticRoute::Activity).then_some(policy),
        ))
    }

    pub fn analyze(self, policy: &ActivityPolicy, analyzed_at: &str) -> Result<DiagnosticUpdate> {
        if self.controller_version != DIAGNOSTIC_CONTROLLER_VERSION {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let route = diagnostic_route(self.source, self.investigation)?
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let step_id = self.step_id(policy, &route)?;
        let update = match route {
            DiagnosticRoute::Activity => {
                let rows = DiagnosticActivityRow::from_originals(self.rows)?;
                observe_diagnostic_activity(self.source, self.parent, &rows, self.checkpoint, policy, analyzed_at)?
                    .into_commit()
            }
            DiagnosticRoute::Focused(analysis, intent) => analysis.interpret(
                &FocusedAnalysisInput {
                    original_activity: self.original_activity,
                    source: self.source,
                    capture: self.parent,
                    rows: self.rows,
                    analyzed_at,
                    intent,
                },
                self.checkpoint,
            )?,
            DiagnosticRoute::RecordedExecution => {
                let previous = self.checkpoint.ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
                DiagnosticCheckpoint::check_observation(Some(previous), &self.source.target, self.parent, analyzed_at)?;
                DiagnosticFocusUpdate::publish(&previous.target, self.parent, previous.episodes.clone(), Vec::new())?
            }
            DiagnosticRoute::Original(_) => DiagnosticOriginalEvidence::new(self.source, self.parent, self.rows)?
                .with_replication_history(self.checkpoint, self.replication_predecessors)?
                .with_counter_predecessors(self.counter_predecessors)?
                .observe(self.checkpoint, self.historical_episodes, analyzed_at)?
                .into_commit(),
            // The result needs its original basis, which only the source-read path can supply.
            DiagnosticRoute::SourceRead => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        Ok(DiagnosticUpdate {
            step_id,
            analyzed_at: culprit_model::UtcInstant::parse(analyzed_at)
                .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
            revisions: update.revisions,
            historical_episodes: self.historical_episodes.to_vec(),
            checkpoint: update.checkpoint,
        })
    }
}
