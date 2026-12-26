//! What the machines below the server had left when an incident began. It says what was measured, never who used it.

use super::{Explanation, IncidentExplanations};
use crate::{
    engines::machines::{Machines, nearest_to_machines, read_at},
    telemetry::DiagnosticEpisode,
};
use culprit_check_kit::own_machines::HadLeft;
use culprit_checks::case::machines::{nearest, not_read};
use culprit_model::{LocalizedText, Result, error::ReadInterval, message};
use culprit_protocol::derived_diagnosis::DerivedMachines;

impl IncidentExplanations<'_> {
    pub(super) fn machines(&self, episode: &DiagnosticEpisode) -> Result<Explanation> {
        let mut said = Explanation::default();
        // Without its first original, the incident keeps what the answer before this one said.
        let Some(opened) = self.originals.capture(&episode.opened_in().capture_ref())? else { return Ok(said) };
        let opened = opened.projection().source();
        let Some(machines) = Machines::of(&opened.target.engine()) else { return Ok(said) };
        let usable = self.originals.usable();
        let originals = usable.iter().map(|original| (*original, original.source()));
        let now =
            nearest_to_machines(opened, originals).and_then(|original| Some((original, read_at(original.source())?)));
        // The collector keeps only the last reads, and an incident can last longer than that. What was read closer to its
        // beginning stays.
        let before = self.last_answer(episode).and_then(|answer| answer.case.machines.clone());
        let read_before = before.as_ref().and_then(|before| before.read.as_ref());
        let reads = [
            now.map(|(original, at)| (Some((original, at)), at)),
            read_before.map(|read| (None, (read.from.as_str(), read.until.as_str()))),
        ];
        let closest = read_at(opened).and_then(|opened| nearest(opened, reads.into_iter().flatten())).flatten();
        let left = match closest {
            Some((original, at)) => (machines.had_left)(original)?.map(|left| (original, at, left)),
            None => None,
        };
        let Some((original, (from, until), HadLeft { machines, others, missing })) = left else {
            said.machines = before.or_else(|| Some(not_read()));
            return Ok(said);
        };
        let mut sentences = Vec::new();
        for machine in machines {
            let availability = message!("view.incident_history.evidence.referenced");
            said.cite(original.reference(machine.position)?, machine.label, availability);
            sentences.push(machine.said);
        }
        sentences.extend(others.into_iter().chain(missing));
        said.machines = Some(DerivedMachines {
            read: Some(ReadInterval { from: from.into(), until: until.into() }),
            said: sentences.into_iter().map(LocalizedText::new).collect(),
        });
        Ok(said)
    }
}

#[cfg(test)]
mod tests;
