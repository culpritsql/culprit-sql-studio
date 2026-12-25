//! What an incident's answer takes over from the one before it. An original that the earlier one read can be gone by now.
use super::{Before, CaseExplanation};
use culprit_model::{Result, i18n::Message, message};
use culprit_protocol::derived_diagnosis::{DerivedImpact, explanation::IncidentExplanation};

impl CaseExplanation {
    /// Starts with everybody and everything that the earlier answer named, and with what it said the case cost. Whatever is
    /// read now adds to it. If every original that the incident links to is here, its sentences are said again from what is
    /// in there now. Otherwise the earlier ones still hold.
    pub fn after(mut earlier: IncidentExplanation, impact: DerivedImpact, originals: Originals) -> Result<Self> {
        let mut next = Self::default();
        let mut participants = std::mem::take(&mut earlier.participants);
        next.case.before = Some(Before {
            omitted_entries: std::mem::take(&mut participants.omitted_entries),
            omitted_edges: std::mem::take(&mut participants.omitted_edges),
            omitted_shared_waits: std::mem::take(&mut participants.omitted_shared_waits),
            impact,
        });
        next.case.merge(participants)?;
        // What is missing stays missing.
        if earlier.limitations.contains(&not_kept()) {
            next.miss_the_earlier_answer();
        }
        next.earlier = (originals == Originals::SomeAreGone).then_some(earlier);
        Ok(next)
    }

    /// There was one, and nobody can say any more what it had.
    pub fn miss_the_earlier_answer(&mut self) {
        self.add_limitation(not_kept());
    }
}

/// Whether the originals that an incident links to can still be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Originals {
    AllAreHere,
    SomeAreGone,
}

fn not_kept() -> Message {
    message!("view.synthesis.limit.earlier_answer_not_kept")
}

/// A sentence that is said again takes the place of the one from then. The others still hold: each says what was seen.
pub(super) fn add_unsaid(now: &mut IncidentExplanation, earlier: IncidentExplanation) {
    let IncidentExplanation { victim_summary, claims, action, verify, .. } = earlier;
    now.victim_summary = now.victim_summary.take().or(victim_summary);
    now.action = now.action.take().or(action);
    now.verify = now.verify.take().or(verify);
    let is_unsaid = |(_, claim): &(_, _)| !now.claims.iter().any(|(_, said)| said.restates(claim));
    let unsaid: Vec<_> = claims.into_iter().filter(is_unsaid).collect();
    now.claims.splice(0..0, unsaid);
    now.add_limitation(message!("view.synthesis.limit.earlier_answer"));
}

#[cfg(test)]
mod tests;
