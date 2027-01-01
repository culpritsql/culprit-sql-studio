//! Offline diagnostic work uses sealed outbox evidence and the same transactional commit owner as native captures.

use culprit_model::{error_detail::OutboxProblem, plan::digest};
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef};

/// The change breaks a rule, and what is saved is whole. The place where this stands names the rule.
macro_rules! rule_broken {
    () => {
        rule_broken!(integrity())
    };
    ($error:expr) => {
        Rejected::Rule(locate_error!($error))
    };
}
pub(crate) use rule_broken;

mod focus_pins;
mod input;
pub(super) use input::QuarantinedInput;
pub(crate) mod journal;
mod original_history;
pub(crate) mod retirement;
#[cfg(feature = "analytical-delivery")]
mod returning;
mod room;
mod runtime;
mod source_read;
#[cfg(test)]
mod tests;
mod writer;

pub(crate) use crate::collector::outbox::diagnostic_types::{
    DiagnosticCheckpointPage, DiagnosticInput, DiagnosticInputRow, DiagnosticInputState, DiagnosticUpdate,
    RestoredInput, controller_target,
};
use crate::collector::outbox::repository::CaptureTx;
use crate::collector::outbox::{
    CaptureStore, Files, RevisionAuthority, artifacts::ValidatedCapture, problem, records::diagnostics as stored,
    repository as capture_journal,
};
pub(crate) use culprit_core::telemetry::diagnostic_custody::{
    eligible_manifest, evidence_cache_source, source_read_result_focus, source_read_retains_rows,
    takes_back_incident_rows_only,
};
use culprit_core::telemetry::diagnostic_custody::{eligible_source, investigation_intent};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Error, Result};
#[cfg(test)]
use rusqlite::{OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

use stored::MAX_CHECKPOINT_BYTES;
const MAX_RESTORED_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_INVESTIGATION_BYTES: usize = crate::collector::collection_files::MAX_MANIFEST_BYTES;

/// A step computed from saved history, which another owner can move on before the step is saved.
pub(crate) enum HistoryStep<T> {
    Saved(T),
    /// Nothing was saved. The error names what moved, and a fresh read can compute the step again.
    Stale(Error),
}
impl<T> HistoryStep<T> {
    /// For a caller that holds the history from its read to its commit, where moved history is a fault.
    pub(crate) fn saved(self) -> Result<T> {
        match self {
            Self::Saved(value) => Ok(value),
            Self::Stale(moved) => Err(moved),
        }
    }
}

/// Why a change of the history isn't saved, or why an answer isn't analyzed. Nothing is written before it is known.
#[derive(Clone, Debug)]
pub(crate) enum Rejected {
    /// The change or the answer itself breaks a rule. What is saved is whole.
    Rule(Error),
    /// Something else failed while the change was checked, for example a saved file that doesn't fit its checksum.
    Failed(Error),
}
pub(crate) type Judged<T> = std::result::Result<T, Rejected>;

/// Why the history doesn't have a change. Only whoever saves something can find no room for it.
#[derive(Clone, Debug)]
pub(crate) enum Unsaved {
    Rejected(Rejected),
    /// It would have to give way. That says nothing against it, and a later try can find more room.
    NoRoom,
}

/// What the history doesn't take of a diagnosis, because it breaks a rule or is over a fixed limit. What is saved is
/// whole.
#[derive(Debug)]
pub(crate) enum Unfit {
    /// Nothing of it can be saved.
    Diagnosis(Error),
    /// Only the steps of these incidents can't. Each of them has one in the diagnosis.
    Incidents(BTreeMap<String, StepRefused>),
}

/// Why the history doesn't take the step of one incident.
#[derive(Clone, Debug)]
pub(crate) enum StepRefused {
    /// It does so at every try.
    Rule(Error),
    /// What is saved and the other steps take too much. A later sample can find more room.
    NoRoom,
}

/// These steps break a rule. None if there is no such step.
fn unfit_steps<'a>(
    refused: impl Iterator<Item = &'a DiagnosticRevision>,
    because: impl Fn() -> Error,
) -> Option<Unfit> {
    let refused = refused.map(|revision| (revision.episode.id.clone(), StepRefused::Rule(because())));
    let refused = refused.collect::<BTreeMap<_, _>>();
    (!refused.is_empty()).then_some(Unfit::Incidents(refused))
}

/// Whether the history refuses this step in a test.
#[cfg(test)]
pub(crate) type Plant = Box<dyn Fn(&DiagnosticRevision) -> bool + Send>;

/// Whoever doesn't say that a rule is broken means a failure, so damage is never taken for a refused change.
impl From<Error> for Rejected {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
impl From<Unfit> for Error {
    fn from(unfit: Unfit) -> Self {
        match unfit {
            Unfit::Diagnosis(error) => error,
            Unfit::Incidents(refused) => {
                refused.into_values().next().map_or_else(|| locate_error!(integrity()), Self::from)
            }
        }
    }
}
impl From<StepRefused> for Error {
    fn from(refused: StepRefused) -> Self {
        match refused {
            StepRefused::Rule(error) => error,
            StepRefused::NoRoom => room::no_room(),
        }
    }
}
impl From<Unfit> for Unsaved {
    fn from(unfit: Unfit) -> Self {
        match unfit {
            Unfit::Incidents(refused) if refused.values().any(|why| matches!(why, StepRefused::NoRoom)) => Self::NoRoom,
            unfit => Self::Rejected(Rejected::Rule(unfit.into())),
        }
    }
}
impl From<Rejected> for Unsaved {
    fn from(rejected: Rejected) -> Self {
        Self::Rejected(rejected)
    }
}
impl From<Error> for Unsaved {
    fn from(error: Error) -> Self {
        Self::Rejected(error.into())
    }
}
/// For whoever does the same with both.
impl From<Unsaved> for Rejected {
    fn from(unsaved: Unsaved) -> Self {
        match unsaved {
            Unsaved::Rejected(rejected) => rejected,
            Unsaved::NoRoom => Self::Rule(room::no_room()),
        }
    }
}
impl From<Unsaved> for Error {
    fn from(unsaved: Unsaved) -> Self {
        Rejected::from(unsaved).into()
    }
}
impl From<Rejected> for Error {
    fn from(rejected: Rejected) -> Self {
        match rejected {
            Rejected::Rule(error) | Rejected::Failed(error) => error,
        }
    }
}

/// It covers the revisions with every digest in them. Their IDs only name them.
fn replay_digest(update: &DiagnosticUpdate) -> Result<String> {
    if !culprit_model::valid_digest(&update.step_id)
        || !update.checkpoint.is_valid()
        || !update.revisions.iter().all(DiagnosticRevision::is_valid)
    {
        return Err(locate_error!(integrity()));
    }
    let DiagnosticUpdate { step_id, checkpoint, historical_episodes, revisions, analyzed_at: _ } = update;
    culprit_protocol::capture_digest(&(step_id, checkpoint, historical_episodes, revisions))
        .map_err(|_| locate_error!(integrity()))
}

fn encode(value: &impl serde::Serialize) -> Result<String> {
    capture_journal::encode(value)
}
fn decode<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|_| locate_error!(integrity()))
}
fn encode_investigation(investigation: Option<&DiagnosticInvestigationLineage>) -> Result<Option<String>> {
    investigation
        .map(|investigation| {
            let encoded = encode(investigation)?;
            if encoded.len() > MAX_INVESTIGATION_BYTES {
                return Err(locate_error!(integrity()));
            }
            Ok(encoded)
        })
        .transpose()
}
fn decode_investigation(encoded: Option<&str>) -> Result<Option<DiagnosticInvestigationLineage>> {
    encoded
        .map(|encoded| {
            if encoded.len() > MAX_INVESTIGATION_BYTES {
                return Err(locate_error!(integrity()));
            }
            decode(encoded)
        })
        .transpose()
}
fn restored_checksum(
    parent: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
    rows: &str,
) -> Result<String> {
    Ok(digest(encode(&(parent, source, investigation, rows))?.as_bytes()))
}
fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}
fn controller_key(parent: &DiagnosticCaptureRef, target: &CollectionTarget, version: u32) -> Result<String> {
    DiagnosticCheckpoint {
        controller_version: version,
        target: target.clone(),
        input: parent.clone(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    }
    .key()
}
fn positioned_references(
    parent: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    rows: Vec<(u32, ExportedRecord)>,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<Vec<DiagnosticInputRow>> {
    if !parent.is_valid() || source.captured_range()?.scope_id != parent.source_scope_id {
        return Err(locate_error!(integrity()));
    }
    let focus = if investigation.is_some() { source_read_result_focus(source, investigation)? } else { None };
    let selected = focus.is_some_and(SourceReadFocus::selects_result_rows) || takes_back_incident_rows_only(source);
    let mut positions = BTreeMap::<String, u32>::new();
    rows.into_iter()
        .map(|(ordinal, row)| {
            if row.capture != parent.capture || focus.is_some_and(|focus| !focus.retains_result_record(&row.record)) {
                return Err(locate_error!(integrity()));
            }
            let previous = positions.get(&row.batch_id).copied();
            if selected {
                if previous.is_some_and(|previous| ordinal <= previous) {
                    return Err(locate_error!(integrity()));
                }
            } else if ordinal != previous.map_or(0, |previous| previous + 1) {
                return Err(locate_error!(integrity()));
            }
            positions.insert(row.batch_id.clone(), ordinal);
            let reference = DiagnosticEvidenceRef::from_export(source, &parent.manifest_sha256, &row, ordinal)?;
            Ok(DiagnosticInputRow { reference, row })
        })
        .collect()
}
