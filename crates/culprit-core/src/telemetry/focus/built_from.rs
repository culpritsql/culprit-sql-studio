//! What an engine says about earlier captures is checked by the engine itself, against the captures that the host loaded.
use super::{ActivityObservation, CollectionDescription, DiagnosticEvidenceRef, DiagnosticFocus, EngineFocus, Result};
use crate::{
    facts::EngineFact,
    telemetry::{
        ActivityFrameEvidence, DiagnosticEpisode, DiagnosticSignal, EngineSignal, RecipeSelector, SourceObservation,
        TelemetryRecord,
    },
};
use culprit_model::CaptureIdentity;
use culprit_protocol::{
    DiagnosticCaptureRef, NativeRecordIdentity,
    activity::ActivityFrameRow,
    diagnostic_revision::FocusPlan,
    own_focus::{BuildsOn, BuiltFrom, FromLaterRow, LaterRow, Provable, SelectionBasis},
};

/// The captures that a read goes back to. The ledger keeps them until the read has its diagnosis. A question names its
/// own. Only a read for the requests of a whole poll, and its answer, don't tell which question it was for. The engine
/// then names the poll.
pub fn originals_of_read(question: Option<&DiagnosticFocus>, read_for: Option<&EngineFact>) -> Vec<CaptureIdentity> {
    if let Some(question) = question {
        return question.references().map(|reference| reference.capture.clone()).collect();
    }
    let Some(from) = read_for.and_then(BuildsOn::built_from) else { return Vec::new() };
    std::iter::once(from.poll.capture).chain(from.selection.later_row().map(|row| row.capture.clone())).collect()
}

/// Something that an engine can check against captures of this host.
pub trait ProvableHere: Provable<CollectionDescription, ActivityObservation, EngineFact> {}
impl<T: Provable<CollectionDescription, ActivityObservation, EngineFact>> ProvableHere for T {}

/// The host itself checks what a question starts from that every engine can ask.
impl BuildsOn for DiagnosticFocus {
    fn built_from(&self) -> Option<BuiltFrom<'_>> {
        self.of_its_engine()?.built_from()
    }
}

impl Provable<CollectionDescription, ActivityObservation, EngineFact> for DiagnosticFocus {
    fn is_shown_by_poll(&self, poll: &ActivityFrameEvidence<'_>) -> Result<bool> {
        self.of_its_engine().map_or(Ok(false), |question| question.is_shown_by_poll(poll))
    }

    fn is_shown_by_row(&self, row: &LaterRow<'_, CollectionDescription, EngineFact>) -> bool {
        self.of_its_engine().is_some_and(|question| question.is_shown_by_row(row))
    }
}

impl DiagnosticFocus {
    /// Whether the row of a later read that this question was made from contradicts it. `None` if it wasn't made from
    /// this row. A row that doesn't contradict it proves nothing, see [`is_proven`].
    pub(crate) fn is_contradicted_by(
        &self,
        reference: &DiagnosticEvidenceRef,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<bool> {
        let fits = || source.later_row(reference, record).is_some_and(|row| self.is_shown_by_row(&row));
        (self.built_from()?.selection.later_row()? == reference).then(|| !fits())
    }
}

/// The host itself checks a signal that every engine can have.
impl BuildsOn for DiagnosticSignal {
    fn built_from(&self) -> Option<BuiltFrom<'_>> {
        self.of_its_engine()?.built_from()
    }
}

impl Provable<CollectionDescription, ActivityObservation, EngineFact> for DiagnosticSignal {
    fn is_shown_by_poll(&self, poll: &ActivityFrameEvidence<'_>) -> Result<bool> {
        self.of_its_engine().map_or(Ok(false), |signal| signal.is_shown_by_poll(poll))
    }

    fn is_shown_by_row(&self, row: &LaterRow<'_, CollectionDescription, EngineFact>) -> bool {
        self.of_its_engine().is_some_and(|signal| signal.is_shown_by_row(row))
    }
}

/// Only an engine makes something out of a row of a later read.
impl FromLaterRow<CollectionDescription, ActivityObservation, EngineFact> for DiagnosticFocus {
    fn from_later_row(
        row: &LaterRow<'_, CollectionDescription, EngineFact>,
        poll: &ActivityFrameEvidence<'_>,
    ) -> Result<FocusPlan<Self>> {
        Ok(EngineFocus::from_later_row(row, poll)?.bind(|question| Self::Engine(*question)))
    }
}

impl FromLaterRow<CollectionDescription, ActivityObservation, EngineFact> for DiagnosticSignal {
    fn from_later_row(
        row: &LaterRow<'_, CollectionDescription, EngineFact>,
        poll: &ActivityFrameEvidence<'_>,
    ) -> Result<FocusPlan<Self>> {
        Ok(EngineSignal::from_later_row(row, poll)?.bind(|signal| Self::Engine(*signal)))
    }
}

impl CollectionDescription {
    /// Whether it saw everybody at one moment, and not only what a question was about.
    pub fn is_poll(&self) -> bool {
        matches!(self.observation, SourceObservation::Activity { header: None, scope: None, .. })
    }

    /// What this read was for, in the words of its engine. `None` if the engine has nothing of its own to say about it.
    pub fn own_scope(&self) -> Option<&EngineFact> {
        match &self.observation {
            SourceObservation::Snapshot { header: None, scope, .. } => scope.as_ref(),
            _ => None,
        }
    }

    /// An answer for the participants of a wait can name only the chain of the original poll.
    pub(crate) fn original_lock_wait(&self) -> Option<DiagnosticCaptureRef> {
        let from = self.own_scope()?.built_from()?;
        matches!(from.selection, SelectionBasis::LockWait { .. }).then_some(from.poll)
    }

    /// The poll that this read was for, as its engine says. That only tells which capture to load: whoever loads it still
    /// checks that the two belong together.
    pub fn original_poll(&self) -> Option<DiagnosticCaptureRef> {
        Some(self.own_scope()?.built_from()?.poll)
    }

    pub(in crate::telemetry) fn later_row<'a>(
        &'a self,
        reference: &'a DiagnosticEvidenceRef,
        record: &'a TelemetryRecord,
    ) -> Option<LaterRow<'a, Self, EngineFact>> {
        let scope = self.own_scope().filter(|_| self.observation.covers_request())?;
        Some(LaterRow { source: self, scope, reference, fact: record.operational()?.body.engine_fact()? })
    }

    /// Whether its engine can find incidents of their own in it. No poll shows them, so its rows stay evidence.
    pub fn finds_incidents(&self) -> bool {
        self.own_scope().is_some_and(|scope| EngineFocus::finds_incidents(scope) == Some(true))
    }

    /// The further question that a row of this read calls for, as its engine says.
    pub fn called_for_by(&self, reference: &DiagnosticEvidenceRef, record: &TelemetryRecord) -> Option<RecipeSelector> {
        EngineFocus::called_for_by(&self.later_row(reference, record)?).map(RecipeSelector::Focused)
    }
}

/// Whether these are the captures that `built` names, and show what it says. The caller loads them, and makes sure that
/// each is whole and has the content that its reference names. Nothing else proves it: a capture alone can only
/// contradict it.
pub fn is_proven(
    built: &impl ProvableHere,
    poll: &ActivityFrameEvidence<'_>,
    row: Option<(&CollectionDescription, &TelemetryRecord)>,
) -> Result<bool> {
    let Some(from) = built.built_from() else { return Ok(false) };
    if !poll.source().is_poll() || !poll.belongs_to(&from.poll) || from.selection.later_row().is_some() != row.is_some()
    {
        return Ok(false);
    }
    if let Some((reference, (source, record))) = from.selection.later_row().zip(row) {
        let row = source.later_row(reference, record).filter(|row| was_read_for(row, poll, &from.poll));
        if !row.is_some_and(|row| built.is_shown_by_row(&row)) {
            return Ok(false);
        }
    }
    if let SelectionBasis::LockWait { waiter, participants } = from.selection {
        let NativeRecordIdentity::Activity(key) = &waiter.native_key else { return Ok(false) };
        let Some((request, parent)) = poll.established_row(key) else { return Ok(false) };
        // A genuine request from the same poll can still be unrelated to this wait.
        if parent != waiter
            || request.waiting_on_lock != Some(true)
            || culprit_checks::blocking::rest_of_the_chain(&poll.into(), key, None) != *participants
        {
            return Ok(false);
        }
    }
    built.is_shown_by_poll(poll)
}

/// Each capture alone can fit, and still belong to another incident. The later read names the poll that it was for, if
/// it was for a certain one, and it ran on the same server.
fn was_read_for(
    row: &LaterRow<'_, CollectionDescription, EngineFact>,
    poll: &ActivityFrameEvidence<'_>,
    named: &DiagnosticCaptureRef,
) -> bool {
    (&row.source.target, &row.source.partition) == (&poll.source().target, &poll.source().partition)
        && row.scope.built_from().is_none_or(|read| read.poll == *named)
}

impl DiagnosticEpisode {
    /// Whether one of the captures that its signal was made from contradicts it, also when the other one isn't here.
    /// `None` if it wasn't made from this row. A capture that doesn't contradict it proves nothing, see [`is_proven`].
    pub(crate) fn is_contradicted_by(
        &self,
        reference: &DiagnosticEvidenceRef,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<bool> {
        let seen = self.signal.seen_by_read()?;
        let fits = if reference == seen.request {
            record.activity_observation().is_some_and(|observation| {
                let row = ActivityFrameRow { observation, reference: Some(reference) };
                let poll = ActivityFrameEvidence::new(source, &[row], false);
                source.is_poll()
                    && source.diagnostic_scope().is_ok_and(|scope| scope.same_scope(&self.scope))
                    && poll.and_then(|poll| self.signal.is_shown_by_poll(&poll)).unwrap_or(false)
            })
        } else if reference == seen.row {
            self.is_from_its_server(source)
                && source.later_row(reference, record).is_some_and(|row| self.signal.is_shown_by_row(&row))
        } else if *reference == self.latest {
            // Another task can wait for the same page by now. Whether it does, was checked with the poll of that read.
            self.is_from_its_server(source) && source.finds_incidents() && source.later_row(reference, record).is_some()
        } else {
            return None;
        };
        Some(!fits)
    }
}
