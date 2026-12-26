//! What the machines below the server had left when an incident began. It says what was measured, never who used it.

use super::{Explanation, IncidentExplanations, NativeProjection, or_nothing};
use crate::{
    engines::machines::{Machines, machines_read_at, nearest_to_machines, read_at},
    telemetry::DiagnosticEpisode,
};
use culprit_check_kit::own_machines::HadLeft;
use culprit_checks::case::{
    Refusal,
    machines::{ReadAt, nearest, not_read},
};
use culprit_evidence::original_projection::{references::RefusedOriginal, usable};
use culprit_model::{Error, LocalizedText, Result, error::ReadInterval, message};
use culprit_protocol::derived_diagnosis::DerivedMachines;

#[derive(Default)]
pub(super) struct HowMuchWasLeft {
    pub said: Explanation,
    /// When the closest read of the machines ended, and why it can't be used.
    pub refused: Option<(String, Error)>,
}

impl HowMuchWasLeft {
    fn known(machines: Option<DerivedMachines>) -> Self {
        Self { said: Explanation { machines, ..Explanation::default() }, refused: None }
    }
}

/// Who has the read that is closest to the beginning.
enum Closest<'a> {
    Original(&'a NativeProjection<'a>),
    /// The collector chose it, and it can't be used.
    Refused(&'a RefusedOriginal),
    /// An incident can last longer than the collector keeps a read for it. What the answer before this one took from a closer
    /// read stays.
    EarlierAnswer,
}

impl IncidentExplanations<'_> {
    pub(super) fn machines(&self, episode: &DiagnosticEpisode) -> Result<HowMuchWasLeft> {
        let Some(machines) = Machines::of(&episode.scope.target.engine()) else { return Ok(HowMuchWasLeft::default()) };
        let before = self.last_answer(episode).and_then(|answer| answer.case.machines.clone());
        // Without its first original, nobody can say which read is the closest.
        let Some(opened) = or_nothing(self.originals.capture(&episode.opened_in().capture_ref()))? else {
            return Ok(HowMuchWasLeft::known(before));
        };
        let opened = opened.projection().source();
        let originals = self.originals.usable();
        let here = nearest_to_machines(opened, originals.iter().map(|original| (*original, original.source())))
            .and_then(|original| Some((Closest::Original(original), read_at(original.source())?)));
        let refused = self.originals.refused_by_reader().iter();
        let refused =
            refused.filter_map(|refused| Some((Closest::Refused(refused), at(refused.machines_at.as_ref()?))));
        let kept = before.as_ref().and_then(|before| Some((Closest::EarlierAnswer, at(before.read.as_ref()?))));
        let reads = here.into_iter().chain(refused).chain(kept).map(|(read, at)| ((read, at), at));
        let closest = read_at(opened).and_then(|opened| nearest(opened, reads));
        let (read, left, is_intact) = match closest {
            Some((Closest::Original(original), read)) => (read, usable(had_left(machines, original))?, true),
            Some((Closest::Refused(refused), read)) => (read, Err(refused.why.clone()), refused.is_intact),
            Some((Closest::EarlierAnswer, _)) => return Ok(HowMuchWasLeft::known(before)),
            None => return Ok(HowMuchWasLeft::known(before.or_else(|| Some(not_read())))),
        };
        Ok(match left {
            Ok(Some(said)) => HowMuchWasLeft { said, refused: None },
            Ok(None) => HowMuchWasLeft::known(before.or_else(|| Some(not_read()))),
            Err(reason) => {
                // What an earlier answer took from a read holds as long as nobody knows that this read is wrong.
                let is_wrong = is_intact && Refusal::of(&reason).doubts_the_content();
                let known = before.as_ref().and_then(|before| before.read.as_ref());
                let holds = known.is_some_and(|known| !is_wrong || at(known) != read);
                let refused = Some((read.1.to_owned(), reason));
                HowMuchWasLeft { refused, ..HowMuchWasLeft::known(before.filter(|_| holds)) }
            }
        })
    }
}

fn at(read: &ReadInterval) -> ReadAt<'_> {
    (&read.from, &read.until)
}

/// `None` if this read never asked for it.
fn had_left(machines: &Machines, original: &NativeProjection<'_>) -> Result<Option<Explanation>> {
    let Some(HadLeft { machines, others, missing }) = (machines.had_left)(original)? else { return Ok(None) };
    let mut said = Explanation::default();
    let mut sentences = Vec::new();
    for machine in machines {
        let availability = message!("view.incident_history.evidence.referenced");
        said.cite(original.reference(machine.position)?, machine.label, availability);
        sentences.push(machine.said);
    }
    sentences.extend(others.into_iter().chain(missing));
    said.machines = Some(DerivedMachines {
        read: machines_read_at(original.source()),
        said: sentences.into_iter().map(LocalizedText::new).collect(),
    });
    Ok(Some(said))
}

#[cfg(test)]
mod tests;
