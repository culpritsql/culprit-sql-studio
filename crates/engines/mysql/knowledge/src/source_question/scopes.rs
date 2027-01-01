//! The question that a capture of MySQL names.

use super::MysqlQuestion;
use crate::facts::MysqlFact;
use culprit_protocol::own_datasets::{AskedQuestion, OwnQuestionScopes};

impl<Row, Read, Focus> OwnQuestionScopes for MysqlFact<Row, Read, Focus> {
    fn scope(question: AskedQuestion<MysqlQuestion>) -> Option<Self> {
        match question {
            // This read writes down whose wait it was asked about. The question alone would lose that.
            AskedQuestion::Own(MysqlQuestion::MetadataLockContext) | AskedQuestion::SecondaryRecovery => None,
            AskedQuestion::Own(
                own @ (MysqlQuestion::GroupMemberLog | MysqlQuestion::ReplicaWriters | MysqlQuestion::ConflictLosers),
            ) => Some(Self::SourceQuestion(own)),
        }
    }

    fn asked(&self) -> Option<AskedQuestion<MysqlQuestion>> {
        match self {
            Self::MetadataLockContextScope(_) => Some(AskedQuestion::Own(MysqlQuestion::MetadataLockContext)),
            Self::SourceQuestion(own) => Some(AskedQuestion::Own(*own)),
            _ => None,
        }
    }

    fn is_urgent(_: AskedQuestion<MysqlQuestion>) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capture_about_a_whole_server_names_its_question() {
        type Fact = MysqlFact<(), (), ()>;
        let of_a_server = [MysqlQuestion::GroupMemberLog, MysqlQuestion::ReplicaWriters, MysqlQuestion::ConflictLosers];
        for asked in of_a_server.map(AskedQuestion::Own) {
            assert_eq!(Fact::scope(asked).unwrap().asked(), Some(asked));
        }
        assert!(Fact::scope(AskedQuestion::Own(MysqlQuestion::MetadataLockContext)).is_none());
    }
}
