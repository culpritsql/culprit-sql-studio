//! Pure data contracts shared by the capture store and offline diagnostic analysis.

use super::problem;
use culprit_core::telemetry::diagnostic_custody::{eligible_source, investigation_intent};
use culprit_core::telemetry::*;
use culprit_model::error_detail::OutboxProblem;
use culprit_model::locate_error;
use culprit_model::{Error, Result};
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, source_observation::ScopeProof};
use std::collections::BTreeMap;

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

/// Why nobody can use the answer to a question, as the error that names the rule. Nothing of it is in its incident, so
/// another try may bring one that can be used.
#[derive(Debug)]
pub(crate) enum UnusableAnswer {
    /// Its file was put into quarantine before its diagnosis.
    Damaged(Error),
    /// Its diagnosis found that it doesn't fit, and the incident says so.
    Misfit(Error),
}

/// The sample that the analysis works on.
#[derive(Debug)]
pub(crate) struct SelectedInput {
    pub observation: String,
    /// All inputs of one target continue the same checkpoint, so they keep their order. None if the input doesn't say it.
    pub target: Option<String>,
}

/// The database that a sample is about, and when it was read.
#[derive(Debug)]
pub(crate) struct SampleOf {
    pub connection: String,
    pub read_at: Option<String>,
}

/// What the choice of the next input passes over.
#[derive(Clone, Debug, Default)]
pub(crate) struct PassedOver {
    pub targets: Vec<String>,
    /// Inputs whose target nobody knows.
    pub inputs: Vec<String>,
    /// By target, the place of the oldest input that only the archive has. The later ones wait for it.
    pub from: BTreeMap<String, i64>,
}

/// An input that was chosen, or why it can't be loaded.
pub(crate) type ChosenInput = std::result::Result<Box<DiagnosticInput>, (SelectedInput, Error)>;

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
    pub(crate) replication_predecessors: Vec<ReplicationHistoryFrame>,
}

impl DiagnosticInputRow {
    pub(crate) fn original(&self) -> DiagnosticOriginalRow<'_> {
        DiagnosticOriginalRow { reference: &self.reference, record: &self.row.record }
    }
}

impl DiagnosticInput {
    pub fn original_rows(&self) -> Vec<DiagnosticOriginalRow<'_>> {
        self.rows.iter().map(DiagnosticInputRow::original).collect()
    }

    /// What the original rows show, together with the reads before this one.
    pub(crate) fn original_evidence(&self) -> Result<DiagnosticOriginalEvidence> {
        let checkpoint = self.checkpoint.as_ref();
        DiagnosticOriginalEvidence::new(&self.source, &self.parent, &self.original_rows())?
            .with_history(checkpoint, &self.replication_predecessors)?
            .with_counter_predecessors(checkpoint, &self.counter_predecessors)
    }

    /// The counters of this read, to compare them with those of `counter_predecessors`.
    pub(crate) fn counter_frame(&self) -> Result<CounterIncidentFrame> {
        let evidence = DiagnosticOriginalEvidence::new(&self.source, &self.parent, &self.original_rows())?;
        evidence.into_counter_frame().ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))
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

    pub fn investigation_intent(&self) -> Result<Option<&DiagnosticInvestigationIntent>> {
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

pub use culprit_core::collector_diagnostics::DiagnosticUpdate;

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
    if !eligible_source(source, investigation)? && !source.finds_incidents() {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(match &source.observation {
        obs if obs.is_source_read_result() => investigation
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?
            .checked_intent()?
            .focus
            .target(),
        SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
            &result.focus.target
        }
        SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => {
            scope.scope_activity_focus().map_or(&source.target, |focus| &focus.target)
        }
        _ => &source.target,
    })
}
