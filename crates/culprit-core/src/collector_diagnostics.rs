//! Native diagnostic interpretation for authenticated Collector input.

use crate::telemetry::*;
use culprit_model::{Result, locate_error};
use culprit_protocol::collector_diagnostics::{
    DiagnosticAnalysis, DiagnosticAnalysisInput, DiagnosticDomain, DiagnosticUpdate, RetainedRoute,
};
use std::collections::BTreeMap;

pub struct NativeDiagnostics;

impl DiagnosticDomain for NativeDiagnostics {
    const CONTROLLER_VERSION: u32 = DIAGNOSTIC_CONTROLLER_VERSION;
    const MAX_INPUTS: u32 = MAX_DIAGNOSTIC_INPUTS as u32;

    type Source = CollectionDescription;
    type Intent = DiagnosticInvestigationIntent;
    type State = DiagnosticCheckpoint;
    type History = BTreeMap<String, Option<DiagnosticEvidenceRef>>;
    type Episode = DiagnosticEpisode;
    type Revision = DiagnosticRevision;
    type Policy = ActivityPolicy;
    type CounterPredecessor = CounterIncidentFrame;
    type ReplicationPredecessor = ReplicationPressureFrame;

    fn is_source_read_result(source: &CollectionDescription) -> bool {
        source.observation.is_source_read_result()
    }

    fn retained_route(source: &CollectionDescription) -> Option<RetainedRoute<'_>> {
        Some(match source.observation.retained_diagnostic_route()? {
            RetainedDiagnosticRoute::VerifyPageParents => RetainedRoute::VerifyParents,
            RetainedDiagnosticRoute::AnalyzePageTasks(parent) => RetainedRoute::AnalyzeTasks(parent),
            RetainedDiagnosticRoute::AttachPageContext => RetainedRoute::AttachContext,
            RetainedDiagnosticRoute::QualifyCompilationAdmission => RetainedRoute::QualifyQuestions,
        })
    }
}

impl<'a> DiagnosticAnalysis<'a> for NativeDiagnostics {
    type Original = DiagnosticOriginalRow<'a>;

    fn analyze(
        input: DiagnosticAnalysisInput<'a, Self, Self::Original>,
        policy: &ActivityPolicy,
        analyzed_at: &str,
    ) -> Result<DiagnosticUpdate<Self>> {
        let intent = input.investigation;
        let (revisions, checkpoint) = match &input.source.observation {
            SourceObservation::Activity { header: None, scope: None, .. } => {
                let rows = input
                    .rows
                    .iter()
                    .map(|row| match row.record {
                        TelemetryRecord::Activity(observation) => {
                            Ok(DiagnosticActivityRow { reference: row.reference, observation })
                        }
                        _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
                    })
                    .collect::<Result<Vec<_>>>()?;
                let update = observe_diagnostic_activity(
                    input.source,
                    input.parent,
                    &rows,
                    input.checkpoint,
                    policy,
                    analyzed_at,
                )?;
                (update.revisions, update.checkpoint)
            }
            observation if let Some(analysis) = observation.focused_analysis() => {
                let update = analysis.interpret(
                    &FocusedAnalysisInput {
                        source: input.source,
                        capture: input.parent,
                        rows: input.rows,
                        analyzed_at,
                        intent,
                    },
                    input.checkpoint,
                )?;
                (update.revisions, update.checkpoint)
            }
            _ if intent.is_some_and(|intent| matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. })) => {
                let mut checkpoint =
                    input.checkpoint.cloned().ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
                checkpoint.input = input.parent.clone();
                (Vec::new(), checkpoint)
            }
            _ if diagnostic_original_source_kind(input.source).is_some() => {
                let update = DiagnosticOriginalEvidence::new(input.source, input.parent, input.rows)?
                    .with_replication_history(input.checkpoint, input.replication_predecessors)?
                    .with_counter_predecessors(input.counter_predecessors)?
                    .observe(input.checkpoint, input.historical_episodes, analyzed_at)?;
                (update.revisions, update.checkpoint)
            }
            _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        let step_id = digest(
            &serde_json::to_vec(&(
                "diagnostic-analysis-v1",
                input.controller_version,
                input.parent,
                input.checkpoint,
                input.original_history,
                input.historical_episodes,
                matches!(input.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
                    .then_some(policy),
            ))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        Ok(DiagnosticUpdate {
            step_id,
            analyzed_at: analyzed_at.into(),
            revisions,
            historical_episodes: input.historical_episodes.to_vec(),
            checkpoint,
        })
    }
}

impl ActivityWaitFocusResult {
    pub fn blocking_contexts_from_originals(
        &self,
        source: &CollectionDescription,
        row: &TelemetryRecord,
        frame: &ActivityFrameEvidence<'_>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        let page = row
            .operational()
            .and_then(|row| row.body.page_wait())
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let participation = crate::page_wait_blocking_participation(source, page, &self.focus.participant, frame)?;
        Ok(participation.references().cloned().collect())
    }
}
