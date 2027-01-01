//! What an answer about an incident is put together from, and how it says that one of these parts is missing.
use super::CaseExplanation;
use culprit_model::{
    Error,
    error::{ErrorCode, ErrorDetail},
    error_detail::{DeliveryProblem, OutboxProblem},
    i18n::{Message, MessageValue},
    message,
};

/// Each part rests on captures of its own. If one of them can't be used, only the part that rests on it is missing.
#[derive(Clone, Copy, Debug)]
pub enum CasePart<'r> {
    /// What only the answer before this one knew.
    EarlierAnswer,
    /// What the server said when it was asked who holds the others up.
    ChainAnswer,
    /// Who was there when the incident began, or the statement that was measured.
    Opening,
    /// What a read for this incident found.
    Report,
    /// The text of the statement that the report is about, if another capture has it.
    StatementText,
    /// The answer to a question that came up later, with what its engine says if that is missing.
    LaterAnswer(fn(Message) -> Message),
    /// What was read about the transaction log.
    Log,
    /// What the machines below the server had left when it began, with the end of the read that would have said it.
    Machines { read_at: &'r str },
    /// How often it came back.
    Pattern,
    /// What the query history said later.
    QueryHistory,
    /// Who changed the most rows, from the two reads of the statement counters around it.
    CountedAround,
    /// What was seen of it later, for example by the last poll.
    SeenLater,
    /// The read that didn't show the trouble any more.
    End,
    /// Something that the incident refers to and that nothing else here rests on.
    Other,
}

impl CasePart<'_> {
    /// That this part isn't there, why, and what can be missing without it.
    pub fn missing(self, reason: &Error) -> Message {
        let why = Refusal::of(reason).because();
        match self {
            Self::EarlierAnswer => message!("view.case.without.earlier_answer", why = why),
            Self::ChainAnswer => message!("view.case.without.chain_answer", why = why),
            Self::Opening => message!("view.case.without.opening", why = why),
            Self::Report => message!("view.case.without.report", why = why),
            Self::StatementText => message!("view.case.without.statement_text", why = why),
            Self::LaterAnswer(without) => without(why),
            Self::Log => message!("view.case.without.log", why = why),
            Self::Machines { read_at } => {
                message!("view.case.without.machines", at = MessageValue::Timestamp(read_at.into()), why = why)
            }
            Self::Pattern => message!("view.case.without.pattern", why = why),
            Self::QueryHistory => message!("view.case.without.query_history", why = why),
            Self::CountedAround => message!("view.case.without.counted_around", why = why),
            Self::SeenLater => message!("view.case.without.seen_later", why = why),
            Self::End => message!("view.case.without.end", why = why),
            Self::Other => message!("view.case.without.other", why = why),
        }
    }
}

/// What is known about a capture that can't be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It contradicts itself or belongs to something else.
    Contradicts,
    /// Nobody can say what was in it: its file is damaged or gone.
    Unreadable,
    /// Nobody has shown that anything in it is wrong: this version doesn't know the form.
    OtherForm,
    /// Nor here: this program was built without the engine that it came from. Another one can read it.
    EngineMissing,
    /// Nor here: there is too much of it.
    TooLarge,
    /// Nobody has looked at it, because the captures before it took all the room that an analysis has.
    NoRoom,
    /// The code failed on it, and nobody has planned for that. The log names the place.
    Unknown,
}

impl Refusal {
    pub fn of(reason: &Error) -> Self {
        match (&reason.detail, reason.code) {
            (Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)), _)
            | (Some(ErrorDetail::Outbox(OutboxProblem::UnsupportedFormat)), _)
            | (None, ErrorCode::Unsupported) => Self::OtherForm,
            (Some(ErrorDetail::EngineMissing), _) => Self::EngineMissing,
            (Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)), _)
            | (Some(ErrorDetail::Outbox(OutboxProblem::Capacity)), _) => Self::TooLarge,
            (Some(ErrorDetail::Outbox(OutboxProblem::NoRoom)), _) => Self::NoRoom,
            // The queue knows only the files. What a capture says is checked by whoever reads it.
            (Some(ErrorDetail::Outbox(_)), _) => Self::Unreadable,
            (Some(ErrorDetail::Delivery(_) | ErrorDetail::CollectionStopped(_)), _)
            | (None, ErrorCode::InvalidInput) => Self::Contradicts,
            _ => Self::Unknown,
        }
    }

    /// Whether the content itself is in doubt. Then nothing that was once said because of it can stay.
    pub fn doubts_the_content(self) -> bool {
        match self {
            Self::Contradicts | Self::Unknown => true,
            Self::Unreadable | Self::OtherForm | Self::EngineMissing | Self::TooLarge | Self::NoRoom => false,
        }
    }

    fn because(self) -> Message {
        match self {
            Self::Contradicts => message!("view.case.without.because.contradicts"),
            Self::Unreadable => message!("view.case.without.because.unreadable"),
            Self::OtherForm => message!("view.case.without.because.other_form"),
            Self::EngineMissing => message!("view.case.without.because.engine_missing"),
            Self::TooLarge => message!("view.case.without.because.too_large"),
            Self::NoRoom => message!("view.case.without.because.no_room"),
            Self::Unknown => message!("view.case.without.because.unknown"),
        }
    }
}

impl CaseExplanation {
    /// Its captures can't be used. Everything else stays as it is.
    pub fn go_without(&mut self, part: CasePart<'_>, reason: &Error) {
        self.add_limitation(part.missing(reason));
    }
}

#[cfg(test)]
mod tests;
