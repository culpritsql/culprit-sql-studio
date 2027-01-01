//! One checked activity frame and its optional row receipts. Storage authenticates the
//! original capture separately before consumers can make claims about a retained read.
use super::{
    ActivityBlockingFocusResult, ActivityFocusSource, ActivityFrameEntry, ActivityIndex, ActivityLock,
    ActivitySnapshotDescription, MAX_ACTIVITY_FRAME_OBSERVATIONS, RequestPoint, RequestSession, SessionKind,
};
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, RetainedRecord, captured_snapshot::CapturedSource,
    invalid_page,
};
use culprit_model::{ActivityKey, Error, NativeActivityIdentity, Result};
use std::collections::{BTreeMap, BTreeSet};

/// The installed observation owns its native row checks and any focused blocking result.
pub trait ActivityFrameSource<Row>: CapturedSource + ActivityFocusSource {
    type NativeLock;
    fn accepts_activity_lock(&self, lock: &Self::NativeLock) -> bool;
    fn validate_activity_row(&self, row: &Row) -> Result<()>;
    fn focused_blocking(&self) -> Option<&ActivityBlockingFocusResult<Row>>;
    fn observed_blocking(&self) -> Option<&ActivityBlockingFocusResult<Row>>;
    fn has_qualified_instance_activity(&self) -> bool {
        false
    }
}

pub struct ActivityFrameRow<'a, Row> {
    pub observation: &'a Row,
    pub reference: Option<&'a DiagnosticEvidenceRef>,
}

impl<Row> Copy for ActivityFrameRow<'_, Row> {}
impl<Row> Clone for ActivityFrameRow<'_, Row> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<'a, Row> ActivityFrameRow<'a, Row> {
    fn unreferenced(observation: &'a Row) -> Self {
        Self { observation, reference: None }
    }
}

pub struct ActivityFrameEvidence<'a, Row, Source> {
    source: &'a Source,
    native: &'a ActivitySnapshotDescription,
    context: NativeReadContext,
    scope_id: String,
    index: ActivityIndex<'a, Row>,
    references: BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
    read_complete: bool,
}

impl<'a, N: RequestSession, L: ActivityLock, Source> ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>
where
    Source: ActivityFrameSource<RequestPoint<N, L>>,
    RequestPoint<N, L>: Clone,
    Source::Record: From<RequestPoint<N, L>>,
{
    pub fn new(
        source: &'a Source,
        rows: &[ActivityFrameRow<'a, RequestPoint<N, L>>],
        read_complete: bool,
    ) -> Result<Self> {
        Self::validate(source, rows.iter().copied(), read_complete, invalid_page)
    }

    /// Reopen one complete activity capture, including its scope when the original roster was empty.
    pub fn from_capture(
        source: &'a Source,
        input: &DiagnosticCaptureRef,
        rows: impl ExactSizeIterator<Item = (&'a DiagnosticEvidenceRef, &'a RequestPoint<N, L>)> + Clone,
    ) -> Result<Self> {
        let rows = rows.map(|(reference, observation)| ActivityFrameRow { observation, reference: Some(reference) });
        let frame = Self::validate(source, rows, true, invalid_page)?;
        // validate_reference_shape has already proved that every row belongs to one capture.
        if !frame.belongs_to(input) {
            return Err(invalid_page());
        }
        Ok(frame)
    }

    pub fn census(source: &'a Source, rows: &'a [RequestPoint<N, L>], read_complete: bool) -> Result<Self> {
        Self::validate(source, rows.iter().map(ActivityFrameRow::unreferenced), read_complete, invalid_page)
    }

    /// Native adapters publish every observed row, even when source visibility was partial.
    /// The snapshot cannot supply a different role or clock from the held reader.
    pub fn from_native(
        source: &'a Source,
        rows: &'a [RequestPoint<N, L>],
        context: &NativeReadContext,
        owner: culprit_model::EngineId,
    ) -> Result<Self> {
        if context.target.engine() != owner {
            return Err(invalid_page());
        }
        let frame = Self::census(source, rows, true)?;
        if frame.context() != context {
            return Err(invalid_page());
        }
        Ok(frame)
    }

    /// Live source mismatches carry a distinct refusal after structural checks have succeeded.
    pub fn live_census(source: &'a Source, rows: &'a [RequestPoint<N, L>], read_complete: bool) -> Result<Self> {
        Self::validate(source, rows.iter().map(ActivityFrameRow::unreferenced), read_complete, || {
            culprit_model::EngineRefusal::InvalidSource.into()
        })
    }

    fn validate(
        source: &'a Source,
        rows: impl ExactSizeIterator<Item = ActivityFrameRow<'a, RequestPoint<N, L>>> + Clone,
        read_complete: bool,
        context_error: fn() -> Error,
    ) -> Result<Self> {
        let native = source.activity_snapshot().ok_or_else(invalid_page)?;
        let (target, partition) = source.target_partition();
        if !native.is_valid()
            || !target.is_valid()
            || !partition.has_valid_shape()
            || rows.len() > MAX_ACTIVITY_FRAME_OBSERVATIONS
            || rows.len() > native.observations as usize
            || read_complete && rows.len() != native.observations as usize
        {
            return Err(invalid_page());
        }
        let profile = N::profile_for_engine(&target.engine());
        let observations = rows.clone().map(|row| row.observation);
        let index = ActivityIndex::of_population(observations, native.population, |row| {
            profile.is_some_and(|profile| row.has_session_generation_authority_for_profile(profile))
        })?;
        let references = validate_reference_shape(native, rows.clone())?;
        let context = native.bind_context(source).map_err(|_| culprit_model::locate_error!(context_error()))?;
        let scope_id =
            Source::Record::receipt_scope_id(source).map_err(|_| culprit_model::locate_error!(context_error()))?;
        for row in rows {
            if let Some(reference) = row.reference {
                if reference.source_scope_id != scope_id {
                    return Err(culprit_model::locate_error!(context_error()));
                }
                // Canonical reconstruction already enforces the export's activity-row proof.
                reference.validate_canonical_record(source, &Source::Record::from(row.observation.clone()))?;
            } else {
                source
                    .validate_activity_row(row.observation)
                    .map_err(|_| culprit_model::locate_error!(context_error()))?;
            }
        }
        Ok(Self { source, native, context, scope_id, index, references, read_complete })
    }
}

impl<'a, Row: ActivityFrameEntry, Source> ActivityFrameEvidence<'a, Row, Source> {
    pub fn source_name(&self) -> &'a str {
        &self.native.coverage.source
    }

    /// A read gap qualifies the population without replacing a native refusal.
    pub fn outcome(&self) -> Result<culprit_model::SourceOutcome> {
        culprit_model::coverage::read_outcome(&self.native.coverage, self.index.by_key().len(), self.read_complete)
    }
    pub fn source(&self) -> &'a Source {
        self.source
    }

    pub fn native(&self) -> &'a ActivitySnapshotDescription {
        self.native
    }

    pub fn context(&self) -> &NativeReadContext {
        &self.context
    }

    /// Whether the sessions of this poll can be followed from one poll to the next.
    pub fn is_qualified(&self) -> bool {
        let ActivitySnapshotDescription { epoch, coverage, .. } = self.native;
        self.context.partition.names_a_run(epoch.as_deref(), coverage.hidden_start.as_deref())
    }

    pub fn read_complete(&self) -> bool {
        self.read_complete
    }

    /// Present receipts have already been checked to share this exact capture. An empty read has no row receipt;
    /// its caller must authenticate the supplied capture header independently.
    pub fn capture_ref(&self) -> Option<DiagnosticCaptureRef> {
        self.references.values().next().map(|reference| reference.capture_ref())
    }

    /// Whether nobody is missing. For somebody of a known kind, `sees_all` asks for less.
    pub fn sees_every_session(&self) -> bool {
        self.read_complete && self.is_qualified() && self.native.coverage.fully_observed()
    }

    /// Whether the read has every session of this kind, also if it stopped at its limit.
    pub fn sees_all(&self, kind: SessionKind) -> bool {
        let listed = |kind| self.index.by_key().values().filter(|row| row.is_kind(kind)).count();
        self.sees_every_session()
            || self.read_complete && self.is_qualified() && self.native.has_all_before_its_limit(kind, listed)
    }

    /// Whether what `key` names is over. A list of everybody that it could be is enough.
    pub fn proves_absence(&self, key: &ActivityKey) -> bool {
        SessionKind::of(key).map_or_else(|| self.sees_every_session(), |kind| self.sees_all(kind))
            && !self.index.by_key().contains_key(key)
            && !self.index.session_generation_is_disqualified(&key.session)
            && !self.has_a_transaction_without_a_name(key)
    }

    /// `key` names a transaction. Its session still has one open, and the server didn't say which one.
    fn has_a_transaction_without_a_name(&self, key: &ActivityKey) -> bool {
        key.transaction.is_some()
            && self.native.coverage.unread_transactions.is_some()
            && self.session_rows(&key.session).any(|row| row.observation.is_kind(SessionKind::IdleInTransaction))
    }

    /// The caller authenticates empty capture headers. A nonempty census without receipts
    /// cannot independently establish membership of any particular capture.
    pub fn belongs_to(&self, input: &DiagnosticCaptureRef) -> bool {
        input.is_valid()
            && self.scope_id == input.source_scope_id
            && self.references.len() == self.index.by_key().len()
            && self.references.values().next().is_none_or(|receipt| receipt.belongs_to(input))
    }

    pub fn row(&self, key: &ActivityKey) -> Option<ActivityFrameRow<'a, Row>> {
        self.index.by_key().get(key).map(|observation| self.wrap(observation))
    }

    /// A complete read, qualified owner and an established generation are required
    /// before an original row and its receipt can authorize a follow-up.
    pub fn established_row(&self, key: &ActivityKey) -> Option<(&'a Row, &'a DiagnosticEvidenceRef)> {
        if !self.read_complete()
            || !self.context().has_qualified_local_owner()
            || !self.has_session_generation_authority(&key.session)
        {
            return None;
        }
        let row = self.row(key)?;
        Some((row.observation, row.reference?))
    }

    /// Every returned row belongs to this one validated read and keeps its own optional original receipt.
    pub fn rows(&self) -> impl Iterator<Item = ActivityFrameRow<'a, Row>> + '_ {
        self.index.by_key().values().map(|observation| self.wrap(observation))
    }

    pub fn session_rows(
        &self,
        session: &NativeActivityIdentity,
    ) -> impl Iterator<Item = ActivityFrameRow<'a, Row>> + '_ {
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
    pub fn index(&self) -> &ActivityIndex<'a, Row> {
        &self.index
    }

    pub fn references(&self) -> &BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef> {
        &self.references
    }

    fn wrap(&self, observation: &'a Row) -> ActivityFrameRow<'a, Row> {
        ActivityFrameRow { observation, reference: self.references.get(observation.activity_key()).copied() }
    }
}

impl<Row: ActivityFrameEntry, Source: ActivityFrameSource<Row>> ActivityFrameEvidence<'_, Row, Source> {
    pub fn blocking_frame(&self) -> crate::blocking::BlockingFrame<'_, Row> {
        crate::blocking::BlockingFrame {
            index: self.index(),
            scope_id: &self.scope_id,
            qualified: self.qualified_blocking_point(),
            read_complete: self.read_complete(),
        }
    }

    pub fn qualified_blocking_point(&self) -> bool {
        self.is_qualified()
            && self
                .source
                .observed_blocking()
                .is_some_and(|result| result.settled() && result.has_visible_point(self.context(), self.native()))
    }
}

impl<N: RequestSession, L: ActivityLock, Source> ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>
where
    Source: ActivityFrameSource<RequestPoint<N, L>>,
    RequestPoint<N, L>: PartialEq,
{
    pub fn accepts_focused_blocking(&self, result: &ActivityBlockingFocusResult<RequestPoint<N, L>>) -> bool {
        self.source.focused_blocking() == Some(result)
            && result.is_valid_source(self.source(), self.native())
            && result.accepts_observations(self.index(), self.read_complete())
    }
    /// Completes the selected owner-context question, never a full lock population or SQL-acquisition history.
    pub fn has_complete_owner_context(&self, result: &ActivityBlockingFocusResult<RequestPoint<N, L>>) -> bool {
        if !self.read_complete()
            || !self.accepts_focused_blocking(result)
            || !result.settled()
            || result.binding != culprit_model::identity::FocusedRequestBinding::Matched
        {
            return false;
        }
        let edges = self.index().blocking_observations();
        !edges.is_empty() && edges.iter().all(|edge| edge.owner_observed && !edge.reports_waiter_session_id())
    }
}

fn validate_reference_shape<'a, Row: ActivityFrameEntry + 'a>(
    native: &ActivitySnapshotDescription,
    rows: impl ExactSizeIterator<Item = ActivityFrameRow<'a, Row>>,
) -> Result<BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>> {
    let count = rows.len();
    let mut capture = None;
    let mut references = BTreeMap::new();
    let mut positions = BTreeSet::new();
    for row in rows {
        let Some(reference) = row.reference else { continue };
        if !reference.is_valid()
            || reference.row_ordinal >= native.observations
            || capture.as_ref().is_some_and(|expected| !reference.belongs_to(expected))
            || !positions.insert((&reference.batch_id, reference.row_ordinal))
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        capture.get_or_insert_with(|| reference.capture_ref());
        references.insert(row.observation.activity_key().clone(), reference);
    }
    if !references.is_empty() && references.len() != count {
        return Err(culprit_model::locate_error!(invalid_page()));
    }
    Ok(references)
}

#[cfg(test)]
mod tests;
