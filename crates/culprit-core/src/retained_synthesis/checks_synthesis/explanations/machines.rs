//! What the machines below the server had left when an incident began. It says what was measured, never who used it.

use super::{Explanation, IncidentExplanations};
use crate::{
    engines::machines::{Machines, nearest_to_machines},
    telemetry::DiagnosticEpisode,
};
use culprit_check_kit::own_machines::HadLeft;
use culprit_checks::case::machines::not_read;
use culprit_model::{Result, message};

impl IncidentExplanations<'_> {
    pub(super) fn machines(&self, episode: &DiagnosticEpisode) -> Result<Explanation> {
        let mut said = Explanation::default();
        // Without its first original, the incident keeps everything that the answer before this one said.
        let Some(opened) = self.originals.capture(&episode.opened_in().capture_ref())? else { return Ok(said) };
        let opened = opened.projection().source();
        let Some(machines) = Machines::of(&opened.target.engine()) else { return Ok(said) };
        let originals = self.originals.all().iter().map(|original| (*original, original.source()));
        let read = match nearest_to_machines(opened, originals) {
            Some(original) => (machines.had_left)(original)?.map(|left| (original, left)),
            None => None,
        };
        let Some((original, HadLeft { machines, others, missing })) = read else {
            said.machines = self.said_before(episode).unwrap_or_else(|| vec![not_read()]);
            return Ok(said);
        };
        for machine in machines {
            let availability = message!("view.incident_history.evidence.referenced");
            said.cite(original.reference(machine.position)?, machine.label, availability);
            said.machines.push(machine.said);
        }
        said.machines.extend(others.into_iter().chain(missing));
        Ok(said)
    }

    /// The collector keeps only the last reads of the machines, and an incident can last longer than that.
    fn said_before(&self, episode: &DiagnosticEpisode) -> Option<Vec<culprit_model::i18n::Message>> {
        let machines = Explanation::said_in(self.last_answer(episode)?).machines;
        (!machines.is_empty()).then_some(machines)
    }
}
