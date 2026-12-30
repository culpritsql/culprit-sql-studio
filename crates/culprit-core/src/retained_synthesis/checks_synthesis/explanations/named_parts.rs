//! Who or what the row that opened an incident names as responsible.
use super::{DiagnosticEpisode, DiagnosticSignal, Explanation, IncidentExplanations, Result};
use culprit_protocol::derived_diagnosis::{participants::DerivedParticipant, responsibility::Named};

impl IncidentExplanations<'_> {
    /// `None` if the row names nobody and nothing, or if nobody has it any more. Then the answer before this one still says it.
    pub(super) fn named_parts(&self, episode: &DiagnosticEpisode) -> Result<Option<Explanation>> {
        let DiagnosticSignal::OriginalObservation { condition, .. } = &episode.signal else { return Ok(None) };
        let Some((original, position)) = self.originals.resolve(&episode.first)? else { return Ok(None) };
        let named = condition.names(original.source(), &original.records()[position].row().record);
        if named.is_empty() {
            return Ok(None);
        }
        let mut said = Explanation::default();
        for one in named {
            let row = original.reference(position)?;
            match one {
                Named::Part(part) => said.participants.blame(part.shown_in(row)?)?,
                Named::Session(session) => {
                    let named = DerivedParticipant::of_a_row(*session, &episode.first_seen_at.canonical(), row)?;
                    said.participants.entries.push(named);
                }
            }
        }
        Ok(Some(said))
    }
}
