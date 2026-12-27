//! With whom an incident's answer begins. That is whoever the poll that opened it saw, also if that is only the request that
//! waited. A later poll takes that place only if nobody can use the first one, and then the answer says so: whoever
//! holds up the others ten minutes later needn't be the one who caused it.
use super::CaseExplanation;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{DiagnosticCaptureRef, derived_diagnosis::explanation::IncidentExplanation};

impl CaseExplanation {
    /// Nobody can use the poll that opened the incident. Whether the answer before this one has a beginning that still
    /// stands: it knows somebody from that poll, or it began with a later one. Then it says that again.
    pub fn begins_as_before(&mut self, opening: &DiagnosticCaptureRef) -> bool {
        if self.case.participants.evidence().any(|seen| seen.capture_ref() == *opening) {
            return true;
        }
        let Some(said) = self.began_later.take() else { return false };
        self.add_limitation(said);
        true
    }

    /// It begins with what a later poll saw at this time.
    pub fn begins_later(&mut self, seen_at: &str) {
        self.add_limitation(later(seen_at));
    }
}

/// What an answer said if it began with a later poll.
pub(super) fn said_later(answer: &IncidentExplanation) -> Option<Message> {
    let sentence = later("");
    answer.limitations.iter().find(|said| said.restates(&sentence)).cloned()
}

fn later(seen_at: &str) -> Message {
    message!("view.case.limit.begins_later", at = MessageValue::Timestamp(seen_at.into()))
}

#[cfg(test)]
mod tests;
