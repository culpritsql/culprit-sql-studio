//! One incident's answer while its parts come in, and what a part costs that can't be used.
use super::{DerivedIncident, Explanation, Result};
use crate::retained_synthesis::LaterHistory;
use culprit_checks::case::{CaseExplanation, CasePart, JudgedExplanation};
use culprit_evidence::original_projection::usable;
use culprit_model::{
    Error, TelemetryInterval, derived_diagnosis::DerivedClaimKind, i18n::Message, moment::MomentTrouble,
};

/// The finished answer, and why some of its parts are missing.
pub(in crate::retained_synthesis::checks_synthesis) struct Answered<'a> {
    pub explained: JudgedExplanation,
    /// The answer before this one, if this one took something over from it.
    pub earlier: Option<&'a DerivedIncident>,
    pub history: Option<LaterHistory<'a>>,
    /// The hour of a query history that showed the incident last.
    pub interval: Option<TelemetryInterval>,
    /// Only an incident that was over at once has it.
    pub trouble: Option<MomentTrouble>,
    pub refused: Vec<Error>,
}

#[cfg(any(test, feature = "test-support"))]
impl Answered<'_> {
    pub(in crate::retained_synthesis::checks_synthesis) fn whole(self) -> Result<JudgedExplanation> {
        self.refused.into_iter().next().map_or(Ok(self.explained), Err)
    }
}

#[derive(Default)]
pub(super) struct Answer {
    pub case: CaseExplanation,
    /// Every rule that a capture broke, once.
    pub refused: Vec<Error>,
}

impl Answer {
    /// The one rule for a capture that can't be used, whatever it is about and whatever is wrong with it: it costs only the
    /// part that rests on it. The answer says which part is missing, and why. Everything else stays, above all who is
    /// responsible, if that doesn't rest on it.
    pub fn part<T>(&mut self, part: CasePart, read: Result<T>) -> Result<Option<T>> {
        Ok(match usable(read)? {
            Ok(read) => Some(read),
            Err(reason) => {
                self.go_without(part, reason);
                None
            }
        })
    }

    pub fn go_without(&mut self, part: CasePart, reason: Error) {
        self.case.go_without(part, &reason);
        if !self.knows(&reason) {
            self.refused.push(reason);
        }
    }

    /// Whether a part is already missing for this reason. Several parts can rest on the same capture.
    pub fn knows(&self, reason: &Error) -> bool {
        let place = |error: &Error| Some(error.diagnostic()?.locator()?.to_string());
        let rule = |error: &Error| (error.code, error.detail, place(error));
        self.refused.iter().any(|known| rule(known) == rule(reason))
    }

    /// Whether this part said anything. What contradicts the parts before it is as little use as a broken capture, so it
    /// leaves nothing behind.
    pub fn add(&mut self, part: CasePart, said: Result<Option<Explanation>>) -> Result<bool> {
        let mut next = self.case.clone();
        let fits = said.and_then(|said| said.map(|said| next.add(said)).transpose());
        let Some(Some(())) = self.part(part, fits)? else { return Ok(false) };
        self.case = next;
        Ok(true)
    }

    pub fn observed(&mut self, sentences: impl IntoIterator<Item = Message>) {
        sentences.into_iter().for_each(|sentence| self.case.claim(DerivedClaimKind::Observed, sentence));
    }
}
