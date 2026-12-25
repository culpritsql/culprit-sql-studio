//! What an incident's answer takes over from the one before it. An original that the earlier one read can be gone by now.
use super::CaseExplanation;
use culprit_model::{Result, message};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

impl CaseExplanation {
    /// Starts with everybody and everything that the earlier answer named. Whatever is read now adds to it.
    pub fn after(mut earlier: IncidentExplanation) -> Result<Self> {
        let mut next = Self::default();
        next.case.merge(std::mem::take(&mut earlier.participants))?;
        next.earlier = Some(earlier);
        Ok(next)
    }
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
