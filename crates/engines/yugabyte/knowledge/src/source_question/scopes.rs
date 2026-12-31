//! The question that a capture of YugabyteDB names.

use super::YugabyteQuestion;
use crate::evidence::YugabyteFact;
use culprit_protocol::own_datasets::{AskedQuestion, OwnQuestionScopes};

impl<Read> OwnQuestionScopes for YugabyteFact<Read> {
    fn scope(question: AskedQuestion<YugabyteQuestion>) -> Option<Self> {
        match question {
            AskedQuestion::Own(own) => Some(Self::SourceQuestion(own)),
            AskedQuestion::SecondaryRecovery => None,
        }
    }

    fn asked(&self) -> Option<AskedQuestion<YugabyteQuestion>> {
        if let Self::SourceQuestion(own) = self { Some(AskedQuestion::Own(*own)) } else { None }
    }

    fn is_urgent(_: AskedQuestion<YugabyteQuestion>) -> bool {
        false
    }
}
