//! The job, the limit, the setting or the maintenance that the row which opened an incident names as responsible.
use super::{DiagnosticEpisode, DiagnosticSignal, Explanation, IncidentExplanations, Result};

impl IncidentExplanations<'_> {
    /// `None` if the row names nothing, or if nobody has it any more. Then the answer before this one still says it.
    pub(super) fn named_parts(&self, episode: &DiagnosticEpisode) -> Result<Option<Explanation>> {
        let DiagnosticSignal::OriginalObservation { condition, .. } = &episode.signal else { return Ok(None) };
        let Some((original, position)) = self.originals.resolve(&episode.first)? else { return Ok(None) };
        let named = condition.names(original.source(), &original.records()[position].row().record);
        if named.is_empty() {
            return Ok(None);
        }
        let mut said = Explanation::default();
        for part in named {
            said.participants.blame(part.shown_in(original.reference(position)?)?)?;
        }
        Ok(Some(said))
    }
}
