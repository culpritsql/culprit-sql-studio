//! The question that a capture of SQL Server names.

use super::MssqlQuestion;
use crate::facts::MssqlFact;
use culprit_protocol::own_datasets::{AskedQuestion, OwnQuestionScopes};

impl<Request, Source, Row> OwnQuestionScopes for MssqlFact<Request, Source, Row> {
    fn scope(question: AskedQuestion<MssqlQuestion>) -> Option<Self> {
        Some(match question {
            AskedQuestion::Own(own) => Self::SourceQuestion(own),
            AskedQuestion::SecondaryRecovery => Self::ReadableSecondaryRecoveryScope,
        })
    }

    fn asked(&self) -> Option<AskedQuestion<MssqlQuestion>> {
        match self {
            Self::SourceQuestion(own) => Some(AskedQuestion::Own(*own)),
            Self::ReadableSecondaryRecoveryScope => Some(AskedQuestion::SecondaryRecovery),
            _ => None,
        }
    }

    /// The next request gets a worker in moments, and then nothing shows any more who had them all. A readable secondary
    /// lets redo wait for the query, so that question can wait too.
    fn is_urgent(question: AskedQuestion<MssqlQuestion>) -> bool {
        question == AskedQuestion::Own(MssqlQuestion::WorkerStarvation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Fact = MssqlFact<(), (), ()>;

    #[test]
    fn a_capture_names_every_question_and_only_that_about_the_workers_is_urgent() {
        let questions = MssqlQuestion::ALL.iter().copied().map(AskedQuestion::Own);
        for question in questions.chain([AskedQuestion::SecondaryRecovery]) {
            assert_eq!(Fact::scope(question).unwrap().asked(), Some(question));
            let about_the_workers = question == AskedQuestion::Own(MssqlQuestion::WorkerStarvation);
            assert_eq!(Fact::is_urgent(question), about_the_workers, "{question:?}");
        }
    }
}
