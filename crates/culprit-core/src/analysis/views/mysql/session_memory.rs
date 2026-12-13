//! Attach MySQL's tracked memory presentation to the common report shape.
use crate::{MemoryParticipantExplanation, MemoryParticipantsReport};
use culprit_model::Result;
use culprit_model::coverage::SourceOutcome;
use culprit_mysql_knowledge::session_memory::SessionMemoryObservation;

pub fn explain(
    observations: &[&SessionMemoryObservation],
    source: Option<&SourceOutcome>,
) -> Result<MemoryParticipantsReport> {
    let presentation = culprit_mysql_knowledge::session_memory::explain(observations, source)?;
    Ok(MemoryParticipantsReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: presentation.title,
        summary: presentation.summary,
        limitations: presentation.limitations,
        entries: presentation
            .entries
            .into_iter()
            .map(|entry| MemoryParticipantExplanation {
                observation_key: entry.observation_key,
                observation_identity: entry.observation_identity,
                mechanism: None,
                qualified_request: None,
                title: entry.title,
                explanation: entry.explanation,
                investigation: entry.investigation,
                verify: entry.verify,
                grant_admission: None,
            })
            .collect(),
        admission_resources: vec![],
    })
}

#[cfg(test)]
mod tests;
