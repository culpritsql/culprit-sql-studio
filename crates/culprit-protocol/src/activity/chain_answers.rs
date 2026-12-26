//! What a follow-up brought back about the sessions that its question named. It is the same for every question that names
//! some, whatever they waited for.
use super::{
    AnswerPart, ChainAnswer, MissingPart, MissingReason,
    chain::{are_valid, is_zero},
    missing_parts,
};
use culprit_model::ErrorCode;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ChainAnswers {
    /// How many others the question had no room for. Those that it named stand in the request.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[ts(as = "Option<u32>", optional)]
    pub left_out: u32,
    /// What the server said about those whom the question named. They don't need to be there still.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ChainAnswer>>", optional)]
    pub answers: Vec<ChainAnswer>,
    /// The parts that it asked for and didn't get.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<MissingPart>>", optional)]
    pub missing: Vec<MissingPart>,
}

impl ChainAnswers {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Another try can still bring a part that ran out of time. One that the server refuses stays missing.
    pub fn ran_out_of_time(&self) -> bool {
        self.missing.iter().any(|part| part.reason == MissingReason::NotInTime)
    }

    /// The error with which the server refused to say what they ran.
    pub fn refused_statements(&self) -> Option<ErrorCode> {
        self.missing.iter().find_map(|one| match (one.part, one.reason) {
            (AnswerPart::Statements, MissingReason::Refused { code }) => Some(code),
            _ => None,
        })
    }

    /// Who waits for whom is always there. This is about what stands with each of them.
    pub fn has_gaps(&self) -> bool {
        self.missing.iter().any(|one| matches!(one.part, AnswerPart::Locks | AnswerPart::Statements))
    }

    /// Without the question, only the answers themselves can be checked.
    pub fn is_valid(&self) -> bool {
        are_valid(&self.answers) && missing_parts::are_valid(&self.missing)
    }
}
