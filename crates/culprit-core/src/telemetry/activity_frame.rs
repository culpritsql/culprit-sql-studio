//! Structural consistency of one original Activity frame. Storage/recovery authenticates its receipts separately.
use super::{ActivityObservation, CollectionDescription, Error, Result, TelemetryRecord, activity::ActivityIndex};
use crate::telemetry::CapturedActivity;
use culprit_model::{ActivityKey, NativeActivityIdentity, error_detail::CollectionStop};
use culprit_protocol::{ActivitySnapshotDescription, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext};
use std::collections::{BTreeMap, BTreeSet};

use culprit_protocol::activity::MAX_ACTIVITY_FRAME_OBSERVATIONS;

#[derive(Clone, Copy)]
pub struct ActivityFrameRow<'a> {
    pub observation: &'a ActivityObservation,
    pub reference: Option<&'a DiagnosticEvidenceRef>,
}

/// Borrowed rows from one native read; neither validation nor a matching digest authenticates their storage owner.
pub struct ActivityFrameEvidence<'a> {
    source: &'a CollectionDescription,
    native: &'a ActivitySnapshotDescription,
    context: NativeReadContext,
    scope_id: String,
    index: ActivityIndex<'a>,
    references: BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
    read_complete: bool,
}

impl<'a> ActivityFrameEvidence<'a> {
    pub fn new(source: &'a CollectionDescription, rows: &[ActivityFrameRow<'a>], read_complete: bool) -> Result<Self> {
        Self::with_context_error(source, rows, read_complete, invalid)
    }

    pub(super) fn with_context_error(
        source: &'a CollectionDescription,
        rows: &[ActivityFrameRow<'a>],
        read_complete: bool,
        context_error: fn() -> Error,
    ) -> Result<Self> {
        let native = validate_header(source, rows.len(), read_complete)?;
        let engine = source.target.engine();
        let index = ActivityIndex::with_authority(rows.iter().map(|row| row.observation), |row| {
            row.has_session_generation_authority_for_engine(&engine)
        })?;
        let references = validate_reference_shape(native, rows)?;

        let context = source.activity_read_context().map_err(|_| culprit_model::locate_error!(context_error()))?;
        let scope = source.captured_range().map_err(|_| culprit_model::locate_error!(context_error()))?.scope_id;
        for row in rows {
            if !source.accepts_activity_locks(row.observation)
                || !source.accepts_activity_scope(row.observation)
                || row.reference.is_some_and(|reference| reference.source_scope_id != scope)
            {
                return Err(culprit_model::locate_error!(context_error()));
            }
            if let Some(reference) = row.reference {
                reference.validate_canonical_record(source, &TelemetryRecord::from(row.observation.clone()))?;
            }
        }
        Ok(Self { source, native, context, scope_id: scope, index, references, read_complete })
    }

    pub(crate) fn blocking_frame(&self) -> culprit_protocol::blocking::BlockingFrame<'_, ActivityObservation> {
        culprit_protocol::blocking::BlockingFrame {
            index: self.index(),
            scope_id: &self.scope_id,
            qualified: self.qualified_blocking_point(),
            read_complete: self.read_complete(),
        }
    }

    pub fn source(&self) -> &'a CollectionDescription {
        self.source
    }

    pub fn native(&self) -> &'a ActivitySnapshotDescription {
        self.native
    }

    pub(super) fn native_context(&self) -> &NativeReadContext {
        &self.context
    }

    pub fn context(&self) -> NativeReadContext {
        self.context.clone()
    }

    pub fn is_qualified(&self) -> bool {
        self.source.is_partition_qualified() && self.native.epoch.is_some()
    }

    pub fn read_complete(&self) -> bool {
        self.read_complete
    }

    /// Present receipts have already been checked to share this exact capture. An empty read has no row receipt;
    /// its caller must authenticate the supplied capture header independently.
    pub(crate) fn capture_ref(&self) -> Option<DiagnosticCaptureRef> {
        self.references.values().next().map(|reference| reference.capture_ref())
    }

    pub fn row(&self, key: &ActivityKey) -> Option<ActivityFrameRow<'a>> {
        self.index.by_key().get(key).map(|observation| self.wrap(observation))
    }

    /// Every returned row belongs to this one validated read and keeps its own optional original receipt.
    pub fn rows(&self) -> impl Iterator<Item = ActivityFrameRow<'a>> + '_ {
        self.index.by_key().values().map(|observation| self.wrap(observation))
    }

    pub fn session_rows(&self, session: &NativeActivityIdentity) -> impl Iterator<Item = ActivityFrameRow<'a>> + '_ {
        self.index.by_session().get(session).into_iter().flatten().map(|observation| self.wrap(observation))
    }

    /// A recorded refusal applies to this whole exact session generation, including other MARS requests.
    /// Raw rows remain available; missing metadata does not create a refusal or a new native identity.
    pub fn has_session_generation_authority(&self, session: &NativeActivityIdentity) -> bool {
        self.index.has_session_generation_authority(session)
    }
    pub fn session_generation_is_disqualified(&self, session: &NativeActivityIdentity) -> bool {
        self.index.session_generation_is_disqualified(session)
    }
    pub(crate) fn index(&self) -> &ActivityIndex<'a> {
        &self.index
    }

    pub(crate) fn references(&self) -> &BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef> {
        &self.references
    }

    fn wrap(&self, observation: &'a ActivityObservation) -> ActivityFrameRow<'a> {
        ActivityFrameRow { observation, reference: self.references.get(&observation.key).copied() }
    }
}

fn validate_header(
    source: &CollectionDescription,
    rows: usize,
    read_complete: bool,
) -> Result<&ActivitySnapshotDescription> {
    let native = source.observation.activity().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if !native.is_valid()
        || !source.target.is_valid()
        || !source.partition.has_valid_shape()
        || rows > MAX_ACTIVITY_FRAME_OBSERVATIONS
        || rows > native.observations as usize
        || read_complete && rows != native.observations as usize
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(native)
}

fn validate_reference_shape<'a>(
    native: &ActivitySnapshotDescription,
    rows: &[ActivityFrameRow<'a>],
) -> Result<BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>> {
    let mut capture = None;
    let mut references = BTreeMap::new();
    let mut positions = BTreeSet::new();
    for row in rows {
        let Some(reference) = row.reference else { continue };
        if !reference.is_valid()
            || reference.row_ordinal >= native.observations
            || capture.as_ref().is_some_and(|expected| *expected != reference.capture_ref())
            || !positions.insert((&reference.batch_id, reference.row_ordinal))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        capture = Some(reference.capture_ref());
        references.insert(row.observation.key.clone(), reference);
    }
    if !references.is_empty() && references.len() != rows.len() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(references)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
pub(crate) mod tests;
