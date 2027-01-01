//! Who or what the row that opened an incident names as responsible.
use super::{DiagnosticEpisode, DiagnosticSignal, Explanation, IncidentExplanations, Result};
use crate::evidence::NativeProjection;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::derived_diagnosis::{participants::DerivedParticipant, responsibility::Named};

/// The text that another row of the capture has, such as the list of the sessions beside that of the groups.
fn text_in(original: &NativeProjection<'_>, key: &str) -> Option<DefinitionPayload> {
    let rows = original.records().iter().filter_map(|one| one.row().record.operational());
    rows.filter(|row| row.observed_sample().key == key).find_map(|row| {
        let texts = row.body.engine_fact()?.definition_fields("");
        texts.first().map(|text| text.payload.clone())
    })
}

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
                    let text =
                        session.session.statement.as_ref().and_then(|ran| text_in(original, ran.row.as_deref()?));
                    let at = episode.first_seen_at.canonical();
                    let named = DerivedParticipant::of_a_row(*session, &at, row, text)?;
                    said.participants.entries.push(named);
                }
                // The incident begins with it, and the polls say who held it up.
                Named::Statement(_) => {}
            }
        }
        Ok(Some(said))
    }
}
