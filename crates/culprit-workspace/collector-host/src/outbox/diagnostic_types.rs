//! Pure data contracts shared by the capture store and offline diagnostic analysis.
use super::problem;
use culprit_core::telemetry::diagnostic_custody::{eligible_source, investigation_intent};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use std::collections::BTreeMap;

/// A single journal-owned roster generation; only that owner can certify local absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OriginalHistoryWitness {
    pub(crate) complete: bool,
    pub(crate) generation: i64,
}
impl OriginalHistoryWitness {
    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }
}

#[derive(Clone, Debug)]
pub struct DiagnosticInputRow {
    pub reference: DiagnosticEvidenceRef,
    pub row: ExportedRecord,
}

/// Local queue knowledge only. Evidence cached from an archive does not establish committed analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticInputState {
    Missing,
    EvidenceOnly,
    Pending,
    Consumed,
}

/// Diagnostic-role rows have verified original receipts. A typed SourceRead control input retains only its
/// authenticated capture/header/lineage; its history body is not materialized as a diagnostic row roster.
#[derive(Clone, Debug)]
pub struct DiagnosticInput {
    pub parent: DiagnosticCaptureRef,
    pub source: CollectionDescription,
    pub investigation: Option<DiagnosticInvestigationLineage>,
    pub connection: String,
    pub rows: Vec<DiagnosticInputRow>,
    pub controller_version: u32,
    pub checkpoint: Option<DiagnosticCheckpoint>,
    pub(crate) expected_head: Option<String>,
    pub(crate) original_history: Option<BTreeMap<String, Option<DiagnosticEvidenceRef>>>,
    pub(crate) historical_episodes: Vec<DiagnosticEpisode>,
    pub(crate) counter_predecessors: Vec<CounterIncidentFrame>,
    pub(crate) replication_predecessors: Vec<ReplicationPressureFrame>,
}

impl DiagnosticInputRow {
    pub(crate) fn original(&self) -> DiagnosticOriginalRow<'_> {
        DiagnosticOriginalRow { reference: &self.reference, record: &self.row.record }
    }
}

impl DiagnosticInput {
    pub(crate) fn original_rows(&self) -> Vec<DiagnosticOriginalRow<'_>> {
        self.rows.iter().map(DiagnosticInputRow::original).collect()
    }

    /// Only authenticated prior bodies enter this roster; a native-group index pointer alone is insufficient.
    pub(crate) fn previous_episode(&self, id: &str) -> Option<&DiagnosticEpisode> {
        self.checkpoint
            .iter()
            .flat_map(|checkpoint| &checkpoint.episodes)
            .chain(&self.historical_episodes)
            .find(|episode| episode.id == id)
    }

    /// The original database owns the controller. Shared native evidence retains its separate source target.
    pub fn controller_target(&self) -> Result<&CollectionTarget> {
        controller_target(&self.source, self.investigation.as_ref())
    }

    pub fn investigation_intent(&self) -> Result<Option<DiagnosticInvestigationIntent>> {
        investigation_intent(&self.source, self.investigation.as_ref())
    }

    /// Reuse the original frame validator after the outbox has authenticated every immutable row receipt.
    pub fn activity_frame(&self) -> Result<ActivityFrameEvidence<'_>> {
        let rows = self
            .rows
            .iter()
            .map(|row| match &row.row.record {
                TelemetryRecord::Activity(observation) => {
                    Ok(ActivityFrameRow { observation, reference: Some(&row.reference) })
                }
                _ => Err(locate_error!(problem(OutboxProblem::Integrity))),
            })
            .collect::<Result<Vec<_>>>()?;
        ActivityFrameEvidence::new(&self.source, &rows, true)
            .map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticUpdate {
    pub step_id: String,
    pub analyzed_at: String,
    pub revisions: Vec<DiagnosticRevision>,
    /// Private transaction replay data, authenticated against original revision bodies before proposal.
    pub historical_episodes: Vec<DiagnosticEpisode>,
    pub checkpoint: DiagnosticCheckpoint,
}

impl DiagnosticUpdate {
    pub(crate) fn replay_digest(&self) -> Result<String> {
        if !valid_digest(&self.step_id)
            || !self.checkpoint.is_valid()
            || !self.revisions.iter().all(DiagnosticRevision::is_valid)
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let revision_ids = self.revisions.iter().map(|revision| &revision.id).collect::<Vec<_>>();
        Ok(digest(
            &serde_json::to_vec(&(&self.step_id, &self.checkpoint, &self.historical_episodes, revision_ids))
                .map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?,
        ))
    }
}

#[derive(Clone, Debug)]
pub struct DiagnosticCheckpointPage {
    pub checkpoints: Vec<DiagnosticCheckpoint>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoredInput {
    pub store_id: String,
    pub parent: DiagnosticCaptureRef,
    pub source: CollectionDescription,
    pub investigation: Option<DiagnosticInvestigationLineage>,
    pub connection: String,
    pub rows: Vec<(u32, ExportedRecord)>,
}

pub(crate) fn controller_target<'a>(
    source: &'a CollectionDescription,
    investigation: Option<&'a DiagnosticInvestigationLineage>,
) -> Result<&'a CollectionTarget> {
    if !eligible_source(source, investigation)? && source.observation.page_wait_targets().is_none() {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(match &source.observation {
        obs if obs.is_source_read_result() => {
            investigation.ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?.focus.target()
        }
        SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
            &result.focus.target
        }
        SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => {
            scope.scope_activity_focus().map_or(&source.target, |focus| &focus.target)
        }
        _ => &source.target,
    })
}
