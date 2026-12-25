//! One incident while its answers are put together. Every answer adds its words, its limits, and who it saw. What all of it
//! amounts to is decided once, after the last one.
use super::{Case, JudgedCase, Status};
use culprit_model::{Result, i18n::Message};
use culprit_protocol::derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipants};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CaseExplanation {
    /// Its participants stay empty: they are in the case.
    words: IncidentExplanation,
    case: Case,
}

/// The finished answer. An engine can't make one, so none can claim how much is known.
#[derive(Clone, Debug, PartialEq)]
pub struct JudgedExplanation {
    pub explanation: IncidentExplanation,
    pub status: Status,
}

impl CaseExplanation {
    pub fn add(&mut self, answer: IncidentExplanation) -> Result<()> {
        // A new part of an answer has to find its place here.
        let IncidentExplanation {
            victim_summary,
            mechanism,
            action,
            verify,
            limitations,
            context_evidence,
            participants,
        } = answer;
        self.case.merge(participants)?;
        let words = &mut self.words;
        let append: [(_, fn(&mut IncidentExplanation, Message)); 4] = [
            (victim_summary, IncidentExplanation::append_victim_message),
            (mechanism, IncidentExplanation::append_mechanism_message),
            (action, IncidentExplanation::append_action_message),
            (verify, IncidentExplanation::append_verify_message),
        ];
        for (message, append) in append {
            if let Some(message) = message {
                append(words, message);
            }
        }
        limitations.into_iter().for_each(|limitation| words.add_limitation(limitation));
        words.context_evidence.extend(context_evidence);
        Ok(())
    }

    pub fn add_limitation(&mut self, limitation: Message) {
        self.words.add_limitation(limitation);
    }

    pub fn append_mechanism_message(&mut self, message: Message) {
        self.words.append_mechanism_message(message);
    }

    /// Everybody whom the answers named so far.
    pub fn participants(&self) -> &DerivedParticipants {
        &self.case.participants
    }

    pub fn has_mechanism(&self) -> bool {
        self.words.mechanism.is_some()
    }

    pub fn judge(self) -> JudgedExplanation {
        let Self { words: mut explanation, case } = self;
        let JudgedCase { participants, status, limitations } = case.judge();
        limitations.into_iter().for_each(|limitation| explanation.add_limitation(limitation));
        explanation.participants = participants;
        JudgedExplanation { explanation, status }
    }
}
