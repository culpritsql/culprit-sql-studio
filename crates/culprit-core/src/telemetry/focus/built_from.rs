//! What an engine says about earlier captures is checked by the engine itself, against the captures that the host loaded.
use super::{ActivityObservation, CollectionDescription, DiagnosticFocus, Result};
use crate::{
    facts::EngineFact,
    telemetry::{ActivityFrameEvidence, SourceObservation, TelemetryRecord},
};
use culprit_model::CaptureIdentity;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    own_focus::{BuildsOn, BuiltFrom, LaterRow, Provable},
};

/// The captures that a read goes back to. The ledger keeps them until the read has its diagnosis. A question names its
/// own. Only a read for the requests of a whole poll, and its answer, don't tell which question it was for. The engine
/// then names the poll.
pub fn originals_of_read(question: Option<&DiagnosticFocus>, read_for: Option<&EngineFact>) -> Vec<CaptureIdentity> {
    if let Some(question) = question {
        return question.references().map(|reference| reference.capture.clone()).collect();
    }
    let Some(from) = read_for.and_then(BuildsOn::built_from) else { return Vec::new() };
    std::iter::once(from.poll.capture).chain(from.row.map(|row| row.capture.clone())).collect()
}

/// Something that an engine can check against captures of this host.
pub trait ProvableHere: Provable<CollectionDescription, ActivityObservation, EngineFact> {}
impl<T: Provable<CollectionDescription, ActivityObservation, EngineFact>> ProvableHere for T {}

/// The host itself checks what a question starts from that every engine can ask.
impl BuildsOn for DiagnosticFocus {
    fn built_from(&self) -> Option<BuiltFrom<'_>> {
        match self {
            Self::Engine(question) => question.built_from(),
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => None,
        }
    }
}

impl Provable<CollectionDescription, ActivityObservation, EngineFact> for DiagnosticFocus {
    fn is_proven_by(
        &self,
        poll: &ActivityFrameEvidence<'_>,
        row: Option<&LaterRow<'_, CollectionDescription, EngineFact>>,
    ) -> Result<bool> {
        match self {
            Self::Engine(question) => question.is_proven_by(poll, row),
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => Ok(false),
        }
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

    fn later_row<'a>(
        &'a self,
        reference: &'a DiagnosticEvidenceRef,
        record: &'a TelemetryRecord,
    ) -> Option<LaterRow<'a, Self, EngineFact>> {
        let scope = self.own_scope().filter(|_| self.observation.covers_request())?;
        Some(LaterRow { source: self, scope, reference, fact: record.operational()?.body.engine_fact()? })
    }
}

/// Whether these are the captures that `built` names, and show what it says. The caller loads them, and makes sure that
/// each is whole and has the content that its reference names.
pub fn is_proven(
    built: &impl ProvableHere,
    poll: &ActivityFrameEvidence<'_>,
    row: Option<(&CollectionDescription, &TelemetryRecord)>,
) -> Result<bool> {
    let Some(from) = built.built_from() else { return Ok(false) };
    if !poll.source().is_poll() || !poll.belongs_to(&from.poll) || from.row.is_some() != row.is_some() {
        return Ok(false);
    }
    let Some((reference, (source, record))) = from.row.zip(row) else { return built.is_proven_by(poll, None) };
    source.later_row(reference, record).map_or(Ok(false), |row| built.is_proven_by(poll, Some(&row)))
}
