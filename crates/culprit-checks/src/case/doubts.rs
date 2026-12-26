//! An answer warns that a statement isn't proven, and another one of the same case can prove it. So a text that doubts it
//! is settled after everything is read.
use culprit_model::i18n::Message;
use culprit_protocol::derived_diagnosis::{
    explanation::{Doubt, IncidentExplanation},
    responsibility::StatementEvidence,
};

pub(super) fn settle(words: &mut IncidentExplanation, doubts: &[Doubt], confirmed_by: &[StatementEvidence]) {
    for Doubt { text, then, .. } in doubts.iter().filter(|doubt| confirmed_by.contains(&doubt.until)) {
        let settled = |said: Message| said.saying_instead(text, then.as_ref());
        for said in [&mut words.victim_summary, &mut words.action, &mut words.verify] {
            *said = said.take().and_then(settled);
        }
        let claims = std::mem::take(&mut words.claims);
        claims
            .into_iter()
            .filter_map(|(kind, said)| Some((kind, settled(said)?)))
            .for_each(|(kind, said)| words.claim(kind, said));
        let limitations = std::mem::take(&mut words.limitations);
        limitations.into_iter().filter_map(settled).for_each(|said| words.add_limitation(said));
    }
}

#[cfg(test)]
mod tests;
