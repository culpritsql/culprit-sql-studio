//! The question that a capture of PostgreSQL names.

use super::PostgresQuestion;
use crate::facts::PostgresFact;
use culprit_protocol::own_datasets::{AskedQuestion, OwnQuestionScopes};

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnQuestionScopes
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    fn scope(question: AskedQuestion<PostgresQuestion>) -> Option<Self> {
        Some(match question {
            AskedQuestion::Own(own) => Self::SourceQuestion(own),
            AskedQuestion::SecondaryRecovery => Self::ReadableSecondaryRecoveryScope,
        })
    }

    fn asked(&self) -> Option<AskedQuestion<PostgresQuestion>> {
        match self {
            Self::SourceQuestion(own) => Some(AskedQuestion::Own(*own)),
            Self::ReadableSecondaryRecoveryScope => Some(AskedQuestion::SecondaryRecovery),
            _ => None,
        }
    }

    /// A standby cancels a query that holds up recovery, by default after 30 seconds (`max_standby_streaming_delay`).
    /// Nothing is left to read about it then.
    fn is_urgent(question: AskedQuestion<PostgresQuestion>) -> bool {
        question == AskedQuestion::SecondaryRecovery
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance::FreezeAge;

    type Fact = PostgresFact<(), (), (), (), (), ()>;

    #[test]
    fn a_capture_names_its_question_and_only_that_about_recovery_is_urgent() {
        for own in PostgresQuestion::ALL.iter().copied().map(AskedQuestion::Own) {
            assert_eq!(Fact::scope(own).unwrap().asked(), Some(own));
            assert!(!Fact::is_urgent(own), "{own:?}");
        }
        let recovery = AskedQuestion::SecondaryRecovery;
        assert_eq!(Fact::scope(recovery).unwrap().asked(), Some(recovery));
        assert!(Fact::is_urgent(recovery));
        let age = FreezeAge { subject: "app".into(), age: 1000.0, freeze_max_age: None };
        assert_eq!(Fact::MultixactFreezeAge(age).asked(), None);
    }
}
