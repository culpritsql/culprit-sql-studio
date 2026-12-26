//! One incident while its answers are put together. Every answer adds its words, its limits, and who it saw. What all of it
//! amounts to is decided once, after the last one.
use super::{Case, JudgedCase, doubts, earlier};
use culprit_model::{Result, derived_diagnosis::DerivedClaimKind, i18n::Message};
use culprit_protocol::derived_diagnosis::{
    CaseVerdict, explanation::IncidentExplanation, participants::DerivedParticipants, responsibility::Responsibility,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CaseExplanation {
    /// Its participants and its shares stay empty: they are in the case.
    words: IncidentExplanation,
    pub(super) case: Case,
    /// The words of the answer before this one, if nobody can read a part of what it had any more.
    pub(super) earlier: Option<IncidentExplanation>,
    /// What it said about its beginning, if that was a later poll.
    pub(super) began_later: Option<Message>,
}

/// The finished answer. An engine can't make one, so none can claim how much is known.
#[derive(Clone, Debug, PartialEq)]
pub struct JudgedExplanation {
    pub explanation: IncidentExplanation,
    pub verdict: CaseVerdict,
}

impl CaseExplanation {
    pub fn add(&mut self, answer: IncidentExplanation) -> Result<()> {
        // A new part of an answer has to find its place here.
        let IncidentExplanation {
            victim_summary,
            claims,
            action,
            verify,
            limitations,
            context_evidence,
            machines,
            participants,
            shares,
            over_day,
            doubts,
        } = answer;
        self.case.merge(participants)?;
        self.case.measured(shares, over_day);
        let words = &mut self.words;
        if let Some(summary) = victim_summary {
            words.append_victim_message(summary);
        }
        if let Some(action) = action {
            words.append_action_message(action);
        }
        if let Some(verify) = verify {
            words.append_verify_message(verify);
        }
        claims.into_iter().for_each(|(kind, claim)| words.claim(kind, claim));
        limitations.into_iter().for_each(|limitation| words.add_limitation(limitation));
        words.context_evidence.extend(context_evidence);
        // The newer answer about them takes the place of the older one.
        words.machines = machines.or(words.machines.take());
        words.doubts.extend(doubts);
        Ok(())
    }

    /// What a later read says about everybody who is known by now. `None` if that is nothing new.
    pub fn improve(&mut self, later: impl FnOnce(&DerivedParticipants) -> Option<DerivedParticipants>) {
        if let Some(better) = later(&self.case.participants) {
            self.case.participants = better;
        }
    }

    pub fn add_limitation(&mut self, limitation: Message) {
        self.words.add_limitation(limitation);
    }

    pub fn claim(&mut self, kind: DerivedClaimKind, message: Message) {
        self.words.claim(kind, message);
    }

    /// Everybody whom the answers named so far.
    pub fn participants(&self) -> &DerivedParticipants {
        &self.case.participants
    }

    /// An answer said what happened, or why.
    pub fn has_claims(&self) -> bool {
        !self.words.claims.is_empty() || self.earlier.as_ref().is_some_and(|earlier| !earlier.claims.is_empty())
    }

    /// `rule` is what the signal of this incident declared.
    pub fn judge(self, rule: Responsibility) -> JudgedExplanation {
        let Self { words: mut explanation, case, earlier, began_later: _ } = self;
        let JudgedCase { participants, verdict, limitations, confirmed_by } = case.judge(rule);
        let doubts = std::mem::take(&mut explanation.doubts);
        doubts::settle(&mut explanation, &doubts, &confirmed_by);
        if let Some(mut earlier) = earlier {
            doubts::settle(&mut earlier, &doubts, &confirmed_by);
            earlier::add_unsaid(&mut explanation, earlier);
        }
        limitations.into_iter().for_each(|limitation| explanation.add_limitation(limitation));
        explanation.participants = participants;
        // What was seen comes first, and what is only possible last.
        explanation.claims.sort_by_key(|(kind, _)| *kind);
        JudgedExplanation { explanation, verdict }
    }
}
