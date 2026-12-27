//! What everybody ran whom a question names. It reads their texts beside its own answer, by the names that the poll had
//! recorded, so it doesn't matter whether they still take part.
use crate::activity::reads::held::blocking::RecordedWork;
use culprit_protocol::{
    DiagnosticCaptureRef,
    activity::{
        ActivityLock, ActivityRequestFocus, AnswerPart, AskedChain, ChainAnswer, ChainAnswers, ChainMember, ChainRead,
        MissingPart, MissingReason, RequestPoint, RequestSession,
    },
};

/// What the poll had recorded of the request itself and of the others.
pub(crate) fn recorded<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    others: &AskedChain,
) -> Vec<RecordedWork> {
    let own = ChainMember::of(&focus.original);
    std::iter::once(&own).chain(&others.members).filter_map(RecordedWork::of).collect()
}

#[derive(Default)]
pub struct AskedTexts {
    pub answers: Vec<ChainAnswer>,
    pub missing: Vec<MissingPart>,
}

impl AskedTexts {
    pub(crate) fn new(answers: Vec<ChainAnswer>, failed: Option<MissingReason>) -> Self {
        let missing = failed.map(|reason| MissingPart { part: AnswerPart::Statements, reason });
        Self { answers, missing: missing.into_iter().collect() }
    }

    /// `None` if nobody asked.
    pub(crate) fn said<N: RequestSession, L: ActivityLock>(
        texts: Option<Self>,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
        others: Option<&AskedChain>,
    ) -> Option<ChainAnswers> {
        others.zip(texts).map(|(asked, texts)| focus.take_answers(asked, texts.answers, texts.missing))
    }
}

/// The same as evidence of a case. It lists nobody who still waits.
pub(crate) fn read<'f, Row>(
    said: Option<&'f ChainAnswers>,
    focus: &'f ActivityRequestFocus<Row>,
    read_at: &'f str,
    capture: &'f DiagnosticCaptureRef,
) -> Option<ChainRead<'f, Row>> {
    Some(ChainRead { said: said?, focus, saw_the_chain: false, rows: Vec::new(), read_at, capture })
}

/// Whether an answer says something about exactly those whom its question named.
pub(crate) fn is_answer_about<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    others: Option<&AskedChain>,
    said: Option<&ChainAnswers>,
) -> bool {
    match (others, said) {
        (Some(asked), Some(said)) => focus.is_answered_by(asked, said),
        (None, None) => true,
        _ => false,
    }
}
